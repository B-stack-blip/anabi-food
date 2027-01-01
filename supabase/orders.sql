-- ANABI customer orders, seller order inbox, and admin order control
-- Run this file in Supabase SQL Editor as the project owner.
-- Checkout is cash-on-delivery or a Mobile Money payment request placeholder.
-- This does NOT collect or verify Mobile Money payments.

create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references auth.users(id) on delete restrict,
  customer_name text not null,
  customer_phone text not null,
  delivery_town text not null,
  delivery_address text not null,
  payment_method text not null check (payment_method in ('cash_on_delivery','momo')),
  payment_status text not null default 'unpaid'
    check (payment_status in ('unpaid','awaiting_payment','paid','failed','refunded')),
  order_status text not null default 'placed'
    check (order_status in ('placed','accepted','preparing','ready','out_for_delivery','delivered','cancelled')),
  total_ghs numeric(12,2) not null check (total_ghs > 0),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.order_items (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references public.orders(id) on delete cascade,
  product_id uuid references public.products(id) on delete set null,
  seller_id uuid not null references auth.users(id) on delete restrict,
  product_name text not null,
  unit_price_ghs numeric(12,2) not null check (unit_price_ghs >= 0),
  quantity integer not null check (quantity > 0),
  line_total_ghs numeric(12,2) not null check (line_total_ghs >= 0)
);

create index if not exists orders_customer_created_idx
  on public.orders(customer_id, created_at desc);
create index if not exists order_items_order_idx on public.order_items(order_id);
create index if not exists order_items_seller_idx on public.order_items(seller_id, order_id);

alter table public.orders enable row level security;
alter table public.order_items enable row level security;

drop policy if exists "Customers read own orders" on public.orders;
create policy "Customers read own orders"
on public.orders for select to authenticated
using (customer_id = (select auth.uid()));

drop policy if exists "Customers read own order items" on public.order_items;
create policy "Customers read own order items"
on public.order_items for select to authenticated
using (exists (
  select 1 from public.orders o
  where o.id = order_id and o.customer_id = (select auth.uid())
));

drop policy if exists "Sellers read their order items" on public.order_items;
create policy "Sellers read their order items"
on public.order_items for select to authenticated
using (seller_id = (select auth.uid()));

create or replace function public.anabi_create_order(
  p_items jsonb,
  p_customer_name text,
  p_customer_phone text,
  p_delivery_town text,
  p_delivery_address text,
  p_payment_method text
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_order_id uuid;
  v_item jsonb;
  v_product public.products%rowtype;
  v_qty integer;
  v_total numeric(12,2) := 0;
  v_seller_id uuid;
  v_item_count integer := 0;
begin
  if auth.uid() is null then raise exception 'Please sign in before placing an order'; end if;
  if length(trim(coalesce(p_customer_name,''))) < 2
     or length(trim(coalesce(p_customer_phone,''))) < 7
     or length(trim(coalesce(p_delivery_town,''))) < 2
     or length(trim(coalesce(p_delivery_address,''))) < 5 then
    raise exception 'Complete your name, phone number, town and delivery address';
  end if;
  if p_payment_method not in ('cash_on_delivery','momo') then
    raise exception 'Unsupported payment method';
  end if;
  if jsonb_typeof(p_items) <> 'array' or jsonb_array_length(p_items) = 0 then
    raise exception 'Your basket is empty';
  end if;

  -- Validate and lock stock before creating the order.
  for v_item in select value from jsonb_array_elements(p_items)
  loop
    v_qty := (v_item->>'quantity')::integer;
    if v_qty < 1 or v_qty > 99 then raise exception 'Invalid item quantity'; end if;
    select * into v_product
    from public.products
    where id = (v_item->>'product_id')::uuid and status = 'active'
    for update;
    if not found then raise exception 'A product is no longer available'; end if;
    if v_product.stock_quantity < v_qty then
      raise exception 'Not enough stock for %', v_product.name;
    end if;
    if v_seller_id is null then v_seller_id := v_product.seller_id; end if;
    if v_seller_id <> v_product.seller_id then
      raise exception 'Please place orders from one shop at a time';
    end if;
    v_total := v_total + (v_product.price_ghs * v_qty);
    v_item_count := v_item_count + 1;
  end loop;

  if v_item_count = 0 then raise exception 'Your basket is empty'; end if;

  insert into public.orders (
    customer_id, customer_name, customer_phone, delivery_town,
    delivery_address, payment_method, payment_status, total_ghs
  ) values (
    auth.uid(), trim(p_customer_name), trim(p_customer_phone),
    trim(p_delivery_town), trim(p_delivery_address), p_payment_method,
    case when p_payment_method = 'momo' then 'awaiting_payment' else 'unpaid' end,
    v_total
  ) returning id into v_order_id;

  for v_item in select value from jsonb_array_elements(p_items)
  loop
    v_qty := (v_item->>'quantity')::integer;
    select * into v_product
    from public.products
    where id = (v_item->>'product_id')::uuid and status = 'active'
    for update;

    insert into public.order_items (
      order_id, product_id, seller_id, product_name,
      unit_price_ghs, quantity, line_total_ghs
    ) values (
      v_order_id, v_product.id, v_product.seller_id, v_product.name,
      v_product.price_ghs, v_qty, v_product.price_ghs * v_qty
    );

    update public.products
    set stock_quantity = stock_quantity - v_qty
    where id = v_product.id;
  end loop;

  return v_order_id;
end;
$$;

create or replace function public.anabi_customer_list_orders()
returns table (
  id uuid, customer_name text, customer_phone text, delivery_town text,
  delivery_address text, payment_method text, payment_status text,
  order_status text, total_ghs numeric, created_at timestamptz, items jsonb
)
language plpgsql security definer set search_path = ''
as $$
begin
  if auth.uid() is null then raise exception 'Sign in required'; end if;
  return query
  select o.id, o.customer_name, o.customer_phone, o.delivery_town,
         o.delivery_address, o.payment_method, o.payment_status,
         o.order_status, o.total_ghs, o.created_at,
         coalesce((select jsonb_agg(jsonb_build_object(
           'product_name', oi.product_name, 'quantity', oi.quantity,
           'unit_price_ghs', oi.unit_price_ghs, 'line_total_ghs', oi.line_total_ghs
         )) from public.order_items oi where oi.order_id = o.id), '[]'::jsonb)
  from public.orders o
  where o.customer_id = auth.uid()
  order by o.created_at desc;
end;
$$;

create or replace function public.anabi_seller_list_orders()
returns table (
  id uuid, customer_name text, customer_phone text, delivery_town text,
  delivery_address text, payment_method text, payment_status text,
  order_status text, total_ghs numeric, created_at timestamptz, items jsonb
)
language plpgsql security definer set search_path = ''
as $$
begin
  if auth.uid() is null then raise exception 'Sign in required'; end if;
  return query
  select distinct o.id, o.customer_name, o.customer_phone, o.delivery_town,
         o.delivery_address, o.payment_method, o.payment_status,
         o.order_status, o.total_ghs, o.created_at,
         (select jsonb_agg(jsonb_build_object(
           'product_name', oi.product_name, 'quantity', oi.quantity,
           'unit_price_ghs', oi.unit_price_ghs, 'line_total_ghs', oi.line_total_ghs
         )) from public.order_items oi where oi.order_id = o.id and oi.seller_id = auth.uid())
  from public.orders o
  join public.order_items own_items on own_items.order_id = o.id
  where own_items.seller_id = auth.uid()
  order by o.created_at desc;
end;
$$;

create or replace function public.anabi_seller_update_order_status(
  p_order_id uuid, p_new_status text
)
returns void
language plpgsql security definer set search_path = ''
as $$
begin
  if not exists (
    select 1 from public.order_items oi
    where oi.order_id = p_order_id and oi.seller_id = auth.uid()
  ) then raise exception 'Seller access required'; end if;
  if p_new_status not in ('accepted','preparing','ready','out_for_delivery','delivered','cancelled') then
    raise exception 'Invalid order status';
  end if;
  update public.orders set order_status = p_new_status, updated_at = now()
  where id = p_order_id and order_status <> 'cancelled';
  if not found then raise exception 'Order not found or already cancelled'; end if;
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
  if not exists (select 1 from public.profiles p where p.id = auth.uid() and p.account_type = 'admin') then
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
  if not exists (select 1 from public.profiles p where p.id = auth.uid() and p.account_type = 'admin') then
    raise exception 'Admin access required';
  end if;
  if p_new_status not in ('placed','accepted','preparing','ready','out_for_delivery','delivered','cancelled') then
    raise exception 'Invalid order status';
  end if;
  update public.orders set order_status = p_new_status, updated_at = now() where id = p_order_id;
  if not found then raise exception 'Order not found'; end if;
end;
$$;

revoke all on function public.anabi_create_order(jsonb,text,text,text,text,text) from public, anon;
revoke all on function public.anabi_customer_list_orders() from public, anon;
revoke all on function public.anabi_seller_list_orders() from public, anon;
revoke all on function public.anabi_seller_update_order_status(uuid,text) from public, anon;
revoke all on function public.anabi_admin_list_orders() from public, anon;
revoke all on function public.anabi_admin_update_order_status(uuid,text) from public, anon;

grant execute on function public.anabi_create_order(jsonb,text,text,text,text,text) to authenticated;
grant execute on function public.anabi_customer_list_orders() to authenticated;
grant execute on function public.anabi_seller_list_orders() to authenticated;
grant execute on function public.anabi_seller_update_order_status(uuid,text) to authenticated;
grant execute on function public.anabi_admin_list_orders() to authenticated;
grant execute on function public.anabi_admin_update_order_status(uuid,text) to authenticated;
