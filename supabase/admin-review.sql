-- ANABI secure admin review workflow
-- Run this in Supabase SQL Editor as the project owner.
-- Before running, replace YOUR_LOGIN_EMAIL with the exact email used for your ANABI account.
-- This manually bootstraps one trusted admin account. Never expose a service-role key in the website.

do $$
declare
  matched_user_id uuid;
begin
  select id into matched_user_id
  from auth.users
  where lower(email) = lower('YOUR_LOGIN_EMAIL');

  if matched_user_id is null then
    raise exception 'No ANABI account found for that email. Sign up and confirm the email first.';
  end if;

  update public.profiles
  set account_type = 'admin'
  where id = matched_user_id;

  if not found then
    raise exception 'Profile row was not found for this account.';
  end if;
end;
$$;

create or replace function public.anabi_admin_list_seller_applications()
returns table (
  id uuid,
  user_id uuid,
  business_name text,
  contact_name text,
  business_phone text,
  town text,
  category text,
  status text,
  created_at timestamptz
)
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.account_type = 'admin'
  ) then
    raise exception 'Admin access required';
  end if;

  return query
  select sa.id, sa.user_id, sa.business_name, sa.contact_name,
         sa.business_phone, sa.town, sa.category, sa.status, sa.created_at
  from public.seller_applications sa
  order by sa.created_at desc;
end;
$$;

create or replace function public.anabi_admin_review_seller_application(
  application_id uuid,
  decision text
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.account_type = 'admin'
  ) then
    raise exception 'Admin access required';
  end if;

  if decision not in ('approved', 'rejected') then
    raise exception 'Decision must be approved or rejected';
  end if;

  update public.seller_applications
  set status = decision
  where id = application_id and status = 'pending';

  if not found then
    raise exception 'Application not found or already reviewed';
  end if;
end;
$$;

create or replace function public.anabi_admin_list_products()
returns table (
  id uuid,
  seller_id uuid,
  name text,
  category text,
  description text,
  price_ghs numeric,
  stock_quantity integer,
  image_url text,
  status text,
  created_at timestamptz
)
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.account_type = 'admin'
  ) then
    raise exception 'Admin access required';
  end if;

  return query
  select pr.id, pr.seller_id, pr.name, pr.category, pr.description,
         pr.price_ghs, pr.stock_quantity, pr.image_url, pr.status, pr.created_at
  from public.products pr
  order by pr.created_at desc;
end;
$$;

create or replace function public.anabi_admin_review_product(
  product_id uuid,
  decision text
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.account_type = 'admin'
  ) then
    raise exception 'Admin access required';
  end if;

  if decision not in ('active', 'rejected') then
    raise exception 'Decision must be active or rejected';
  end if;

  update public.products
  set status = decision
  where id = product_id and status = 'pending';

  if not found then
    raise exception 'Product not found or already reviewed';
  end if;
end;
$$;

revoke all on function public.anabi_admin_list_seller_applications() from public, anon;
revoke all on function public.anabi_admin_review_seller_application(uuid, text) from public, anon;
revoke all on function public.anabi_admin_list_products() from public, anon;
revoke all on function public.anabi_admin_review_product(uuid, text) from public, anon;

grant execute on function public.anabi_admin_list_seller_applications() to authenticated;
grant execute on function public.anabi_admin_review_seller_application(uuid, text) to authenticated;
grant execute on function public.anabi_admin_list_products() to authenticated;
grant execute on function public.anabi_admin_review_product(uuid, text) to authenticated;
