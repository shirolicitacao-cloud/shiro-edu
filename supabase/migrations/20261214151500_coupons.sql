-- Coupons for SHIRO licenses and invoice discounts are separate.
alter table public.edu_admin_coupons
  add column max_uses integer check (max_uses between 1 and 1000000),
  add column used_count integer not null default 0 check (used_count >= 0),
  add column archived_at timestamptz,
  add constraint edu_coupon_capacity check (max_uses is null or used_count <= max_uses);

-- Backfill known manual redemptions from the plan audit, without changing plans.
create table edu_private.plan_coupon_redemptions (
  code text not null references public.edu_admin_coupons(code),
  institution_id uuid not null references public.edu_institutions(id) on delete cascade,
  primary key (code,institution_id)
);
insert into edu_private.plan_coupon_redemptions
select distinct c.code,h.institution_id
from edu_private.license_benefit_history h join public.edu_admin_coupons c
on h.reason='Cupom '||c.code and h.created_at>=c.created_at;
update public.edu_admin_coupons c set used_count=(
select count(*) from edu_private.plan_coupon_redemptions r where r.code=c.code);

-- Existing client creates coupons via insert; monetary/usage fields cannot be
-- altered directly. The administrative RPCs handle changes and the audit.
revoke insert on public.edu_admin_coupons from public,anon,authenticated;
grant insert (code,fixed_cents,rate,created_by,max_uses) on public.edu_admin_coupons to authenticated;

create function edu_private.edu_plan_coupon_guard() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  if not exists(select 1 from public.edu_admins where user_id=auth.uid())
  then raise exception 'Acesso administrativo necessário.'; end if;
  perform pg_advisory_xact_lock(hashtextextended('shiro-commercial-code:'||new.code,0));
  if new.code='SHIRO10' or exists(select 1 from public.edu_institutions where code=new.code)
  then raise exception 'Código reservado ou já utilizado como indicação.'; end if;
  return new;
end $$;
create trigger edu_plan_coupon_guard before insert on public.edu_admin_coupons
for each row execute function edu_private.edu_plan_coupon_guard();

create function edu_private.edu_archive_plan_coupon(p_code text) returns void
language plpgsql security definer set search_path='' as $$
begin
  if not exists(select 1 from public.edu_admins where user_id=auth.uid())
  then raise exception 'Acesso administrativo necessário.'; end if;
  update public.edu_admin_coupons set archived_at=now()
  where code=p_code and archived_at is null;
  if not found then raise exception 'Cupom indisponível.'; end if;
  insert into public.edu_admin_events(actor,action,detail) values(auth.uid(),'Cupom excluído',p_code);
end $$;

create function edu_private.edu_record_plan_coupon(p_code text,p_institution uuid)
returns public.edu_admin_coupons language plpgsql set search_path='' as $$
declare cp public.edu_admin_coupons%rowtype;
begin
  select * into cp from public.edu_admin_coupons where code=p_code for update;
  if not found or cp.archived_at is not null
  then raise exception 'Cupom indisponível.'; end if;
  if cp.max_uses is not null and cp.used_count>=cp.max_uses
  then raise exception 'Este cupom atingiu o limite de instituições.'; end if;
  insert into edu_private.plan_coupon_redemptions values(p_code,p_institution) on conflict do nothing;
  if not found then raise exception 'Esta instituição já usou este cupom.'; end if;
  update public.edu_admin_coupons set used_count=used_count+1 where code=p_code;
  return cp;
end $$;

create function edu_private.edu_apply_plan_coupon(p_code text,p_institution uuid) returns void
language plpgsql security definer set search_path='' as $$
declare cp public.edu_admin_coupons%rowtype;
begin
  if not exists(select 1 from public.edu_admins where user_id=auth.uid())
  then raise exception 'Acesso administrativo necessário.'; end if;
  cp:=edu_private.edu_record_plan_coupon(p_code,p_institution);
  perform edu_private.edu_admin_set_plan(p_institution,cp.fixed_cents,cp.rate,'Cupom '||cp.code);
end $$;

create table edu_private.student_coupons (
  institution_id uuid not null references public.edu_institutions(id) on delete cascade,
  code text not null check (code ~ '^[A-Z0-9]{3,16}$'),
  percent numeric(4,2) not null check (percent between 0.01 and 99.99),
  archived_at timestamptz,
  created_at timestamptz not null default now(),
  primary key(institution_id,code)
);
create table edu_private.student_coupon_redemptions (
  invoice_id uuid primary key references public.edu_invoices(id) on delete cascade,
  code text not null,
  percent numeric(4,2) not null,
  applied_on date not null
);
alter table edu_private.plan_coupon_redemptions enable row level security;
alter table edu_private.student_coupons enable row level security;
alter table edu_private.student_coupon_redemptions enable row level security;

create function edu_private.edu_manage_student_coupons(p_institution uuid,p_code text,p_percent numeric,p_action text)
returns jsonb language plpgsql security definer set search_path='' as $$
declare k text:=upper(btrim(p_code));
begin
  if not exists(select 1 from public.edu_institutions where id=p_institution and owner_id=auth.uid() and archived_at is null)
  then raise exception 'Acesso exclusivo da instituição.'; end if;
  if p_action='create' then
    if k is null or k !~ '^[A-Z0-9]{3,16}$' or p_percent is null or p_percent not between .01 and 99.99
    then raise exception 'Confira o código e o percentual (0,01 a 99,99).'; end if;
    insert into edu_private.student_coupons(institution_id,code,percent) values(p_institution,k,p_percent) on conflict do nothing;
    if not found then raise exception 'Este código já foi usado na instituição. Escolha outro.'; end if;
  elsif p_action='archive' then
    update edu_private.student_coupons set archived_at=now() where institution_id=p_institution and code=k and archived_at is null;
    if not found then raise exception 'Cupom indisponível.'; end if;
  elsif p_action is distinct from 'list' then
    raise exception 'Operação inválida.';
  end if;
  return coalesce((select jsonb_agg(jsonb_build_object('code',code,'percent',percent) order by created_at desc)
    from edu_private.student_coupons where institution_id=p_institution and archived_at is null),'[]'::jsonb);
end $$;

create function edu_private.edu_redeem_student_coupon(p_invoice uuid,p_code text) returns void
language plpgsql security definer set search_path='' as $$
declare i public.edu_invoices%rowtype; cp edu_private.student_coupons%rowtype;
  d date:=(now() at time zone 'America/Sao_Paulo')::date;
begin
  select * into i from public.edu_invoices where id=p_invoice and requester_id=auth.uid() and cancelled_at is null for update;
  if not found or i.kind<>'tuition' or i.due_date<d or i.amount_cents<=1
    or exists(select 1 from public.edu_payments where invoice_id=i.id and reversed_at is null)
    or exists(select 1 from public.edu_payment_reports where invoice_id=i.id)
  then raise exception 'Use o código em uma mensalidade em aberto, até o vencimento e antes de informar o pagamento.'; end if;
  select * into cp from edu_private.student_coupons where institution_id=i.institution_id and code=upper(btrim(p_code)) and archived_at is null for share;
  if not found then raise exception 'Código inválido para esta instituição.'; end if;
  insert into edu_private.student_coupon_redemptions values(i.id,cp.code,cp.percent,d) on conflict do nothing;
  if not found then raise exception 'Esta mensalidade já tem um código aplicado.'; end if;
end $$;

-- Keep coupon application and payment reporting serialized on the invoice.
create function edu_private.edu_lock_report_invoice() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  perform 1 from public.edu_invoices where id=new.invoice_id and requester_id=auth.uid() and cancelled_at is null for update;
  if not found or exists(select 1 from public.edu_payments where invoice_id=new.invoice_id and reversed_at is null)
  then raise exception 'Cobrança indisponível para informar pagamento.'; end if;
  return new;
end $$;
create trigger edu_lock_report_invoice before insert on public.edu_payment_reports
for each row execute function edu_private.edu_lock_report_invoice();

create or replace function edu_private.edu_quote_at(p_invoice uuid,p_date date) returns jsonb
language plpgsql security definer set search_path='' as $$
declare u uuid:=auth.uid(); i public.edu_invoices%rowtype; c public.edu_contracts%rowtype;
  early int:=0; coupon int:=0; disc int:=0; extra int:=0; code text;
begin
  select * into i from public.edu_invoices where id=p_invoice and cancelled_at is null;
  if u is null or i.id is null or not (i.requester_id=u or exists(select 1 from public.edu_institutions where id=i.institution_id and owner_id=u))
  then raise exception 'Cobrança indisponível'; end if;
  if exists(select 1 from public.edu_payments where invoice_id=i.id and reversed_at is null)
  then return jsonb_build_object('paid',true); end if;
  select * into c from public.edu_contracts where id=i.contract_id;
  if i.kind='tuition' then
    if p_date<=i.due_date-5 then
      early:=least(i.amount_cents,round(i.tuition_cents*c.early_discount_pct/100)::int);
    end if;
    select least(i.amount_cents-1,round(i.tuition_cents*r.percent/100)::int),r.code into coupon,code
      from edu_private.student_coupon_redemptions r where r.invoice_id=i.id and r.applied_on<=p_date;
    disc:=greatest(early,coalesce(coupon,0));
  end if;
  if p_date>i.due_date then
    extra:=round((i.amount_cents-disc)*(c.late_fine_pct/100+c.late_interest_pct/100*(p_date-i.due_date)/30.0))::int;
  end if;
  return jsonb_build_object('paid',false,'amount_cents',greatest(0,i.amount_cents-disc+extra),
    'discount_cents',disc,'coupon_cents',coalesce(coupon,0),'coupon_code',code,
    'charge_cents',extra,'tuition_cents',greatest(0,i.tuition_cents-disc),'date',p_date);
end $$;

create function public.edu_archive_plan_coupon(p_code text) returns void
language sql set search_path='' as $$select edu_private.edu_archive_plan_coupon(p_code)$$;
create function public.edu_apply_plan_coupon(p_code text,p_institution uuid) returns void
language sql set search_path='' as $$select edu_private.edu_apply_plan_coupon(p_code,p_institution)$$;
create function public.edu_manage_student_coupons(p_institution uuid,p_code text,p_percent numeric,p_action text) returns jsonb
language sql set search_path='' as $$select edu_private.edu_manage_student_coupons(p_institution,p_code,p_percent,p_action)$$;
create function public.edu_redeem_student_coupon(p_invoice uuid,p_code text) returns void
language sql set search_path='' as $$select edu_private.edu_redeem_student_coupon(p_invoice,p_code)$$;

do $$
declare fn text; s text;
begin
  foreach fn in array array['edu_archive_plan_coupon(text)','edu_apply_plan_coupon(text,uuid)',
    'edu_manage_student_coupons(uuid,text,numeric,text)','edu_redeem_student_coupon(uuid,text)'] loop
    foreach s in array array['public','edu_private'] loop
      execute 'revoke all on function '||s||'.'||fn||' from public,anon';
      execute 'grant execute on function '||s||'.'||fn||' to authenticated';
    end loop;
  end loop;
end $$;
revoke all on function edu_private.edu_plan_coupon_guard(),edu_private.edu_lock_report_invoice(),
  edu_private.edu_record_plan_coupon(text,uuid) from public,anon,authenticated;

CREATE OR REPLACE FUNCTION edu_private.edu_create_institution(p_name text, p_code text, p_subject text, p_pix text, p_person text, p_document text, p_owner text, p_promo text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$declare u uuid:=auth.uid(); k text:=upper(btrim(p_code)); promo text:=upper(btrim(coalesce(p_promo,''))); d text:=regexp_replace(coalesce(p_document,''),'[^0-9]','','g'); v_id uuid; n int; j int; ksum int; w int; dg int; digits int; cp public.edu_admin_coupons%rowtype; is_coupon boolean; begin
if u is null or not exists(select 1 from public.edu_profiles where user_id=u and account_kind='institution') then raise exception 'Perfil de instituição necessário.'; end if;
perform pg_advisory_xact_lock(hashtextextended(u::text,0));
if exists(select 1 from public.edu_institutions where owner_id=u and archived_at is null) then raise exception 'Já existe uma instituição ativa para esta conta.'; end if;
if p_person is null or p_person not in ('PF','PJ') or p_owner is null or char_length(btrim(p_owner)) not between 1 and 150 or p_pix is null or char_length(btrim(p_pix)) not between 1 and 160 or p_subject is null or char_length(p_subject)>150 then raise exception 'Confira os dados cadastrais.'; end if;
n:=case p_person when 'PF' then 11 else 14 end;
if length(d)<>n or d=repeat(left(d,1),n) then raise exception 'CPF ou CNPJ inválido.'; end if;
for digits in n-2..n-1 loop
ksum:=0;
for j in 1..digits loop
w:=case when n=11 then digits+2-j else ((digits-j) % 8)+2 end;
ksum:=ksum+substring(d from j for 1)::int*w;
end loop;
dg:=case when ksum%11<2 then 0 else 11-ksum%11 end;
if dg<>substring(d from digits+1 for 1)::int then raise exception 'CPF ou CNPJ inválido.'; end if;
end loop;
perform pg_advisory_xact_lock(hashtextextended('shiro-commercial-code:'||k,0));
if exists(select 1 from public.edu_admin_coupons where code=k) then
  raise exception 'Escolha outro código para identificar sua instituição.';
end if;
select * into cp from public.edu_admin_coupons where code=promo for update;
is_coupon:=found;
if is_coupon and (cp.archived_at is not null or (cp.max_uses is not null and cp.used_count>=cp.max_uses)) then
  raise exception 'O cupom está indisponível ou atingiu o limite de instituições.';
end if;
if not is_coupon and promo<>'' and promo<>'SHIRO10' and not exists(
  select 1 from public.edu_institutions where code=promo and not blocked and archived_at is null and owner_id<>u)
then raise exception 'Código de desconto ou indicação inválido.'; end if;
insert into public.edu_institutions(owner_id,name,code,subject,pix_key,monthly_fee_cents,commission_pct)
values(u,btrim(p_name),k,btrim(p_subject),btrim(p_pix),
  case when is_coupon then cp.fixed_cents when promo='' then 2000 else 1000 end,
  case when is_coupon then cp.rate else 1 end) returning id into v_id;
if is_coupon then perform edu_private.edu_record_plan_coupon(promo,v_id); end if;
insert into edu_private.institution_identity(institution_id,person_kind,document,legal_owner,promo_code)
values(v_id,p_person,d,btrim(p_owner),nullif(promo,''));
return v_id; end;$function$;
