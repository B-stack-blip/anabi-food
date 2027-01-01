-- ANABI owner MFA enforcement migration
-- Run once in Supabase SQL Editor as the project owner.
-- Admin RPCs now require BOTH the admin role and an aal2 (MFA-verified) session.
-- This file does not create or promote any admin account.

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
  if coalesce(auth.jwt() ->> 'aal', '') <> 'aal2' then
    raise exception 'MFA verification required';
  end if;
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
  if coalesce(auth.jwt() ->> 'aal', '') <> 'aal2' then
    raise exception 'MFA verification required';
  end if;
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
  if coalesce(auth.jwt() ->> 'aal', '') <> 'aal2' then
    raise exception 'MFA verification required';
  end if;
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
  if coalesce(auth.jwt() ->> 'aal', '') <> 'aal2' then
    raise exception 'MFA verification required';
  end if;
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

create or replace function public.anabi_admin_list_orders()
returns table (
  id uuid, customer_name text, customer_phone text, delivery_town text,
  delivery_address text, payment_method text, payment_status text,
  order_status text, total_ghs numeric, created_at timestamptz, items jsonb
)
language plpgsql security definer set search_path = ''
as $$
begin
  if coalesce(auth.jwt() ->> 'aal', '') <> 'aal2' then
    raise exception 'MFA verification required';
  end if;
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.account_type = 'admin'
  ) then
    raise exception 'Admin access required';
  end if;
  return query
  select o.id, o.customer_name, o.customer_phone, o.delivery_town,
         o.delivery_address, o.payment_method, o.payment_status,
         o.order_status, o.total_ghs, o.created_at,
         coalesce((select jsonb_agg(jsonb_build_object(
           'product_name', oi.product_name, 'quantity', oi.quantity,
           'unit_price_ghs', oi.unit_price_ghs, 'line_total_ghs', oi.line_total_ghs
         )) from public.order_items oi where oi.order_id = o.id), '[]'::jsonb)
  from public.orders o order by o.created_at desc;
end;
$$;

create or replace function public.anabi_admin_update_order_status(
  p_order_id uuid, p_new_status text
)
returns void
language plpgsql security definer set search_path = ''
as $$
begin
  if coalesce(auth.jwt() ->> 'aal', '') <> 'aal2' then
    raise exception 'MFA verification required';
  end if;
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.account_type = 'admin'
  ) then
    raise exception 'Admin access required';
  end if;
  if p_new_status not in ('placed','accepted','preparing','ready','out_for_delivery','delivered','cancelled') then
    raise exception 'Invalid order status';
  end if;
  update public.orders set order_status = p_new_status, updated_at = now() where id = p_order_id;
  if not found then raise exception 'Order not found'; end if;
end;
$$;

revoke all on function public.anabi_admin_list_seller_applications() from public, anon;
revoke all on function public.anabi_admin_review_seller_application(uuid, text) from public, anon;
revoke all on function public.anabi_admin_list_products() from public, anon;
revoke all on function public.anabi_admin_review_product(uuid, text) from public, anon;
revoke all on function public.anabi_admin_list_orders() from public, anon;
revoke all on function public.anabi_admin_update_order_status(uuid, text) from public, anon;

grant execute on function public.anabi_admin_list_seller_applications() to authenticated;
grant execute on function public.anabi_admin_review_seller_application(uuid, text) to authenticated;
grant execute on function public.anabi_admin_list_products() to authenticated;
grant execute on function public.anabi_admin_review_product(uuid, text) to authenticated;
grant execute on function public.anabi_admin_list_orders() to authenticated;
grant execute on function public.anabi_admin_update_order_status(uuid, text) to authenticated;
