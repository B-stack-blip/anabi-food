-- ANABI marketplace foundation
-- Run this entire file in Supabase SQL Editor as the project owner.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  phone text,
  account_type text not null default 'customer' check (account_type in ('customer','seller','admin')),
  created_at timestamptz not null default now()
);

create table if not exists public.seller_applications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references auth.users(id) on delete cascade,
  business_name text not null,
  contact_name text not null,
  business_phone text not null,
  town text not null,
  category text not null,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  created_at timestamptz not null default now()
);

create table if not exists public.products (
  id uuid primary key default gen_random_uuid(),
  seller_id uuid not null references auth.users(id) on delete cascade,
  name text not null,
  category text not null,
  description text,
  price_ghs numeric(12,2) not null check (price_ghs >= 0),
  image_url text,
  status text not null default 'pending' check (status in ('pending','active','rejected')),
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

-- Customers may edit their contact details, but cannot grant themselves seller/admin roles.
revoke update on table public.profiles from authenticated;
grant update (full_name, phone) on table public.profiles to authenticated;
alter table public.seller_applications enable row level security;
alter table public.products enable row level security;

drop policy if exists "Users can read own profile" on public.profiles;
create policy "Users can read own profile"
on public.profiles for select to authenticated
using (auth.uid() = id);

drop policy if exists "Users can update own profile" on public.profiles;
create policy "Users can update own profile"
on public.profiles for update to authenticated
using (auth.uid() = id)
with check (auth.uid() = id and account_type <> 'admin');

drop policy if exists "Users can create own profile" on public.profiles;
create policy "Users can create own profile"
on public.profiles for insert to authenticated
with check (auth.uid() = id and account_type = 'customer');

drop policy if exists "Users can read own seller application" on public.seller_applications;
create policy "Users can read own seller application"
on public.seller_applications for select to authenticated
using (auth.uid() = user_id);

drop policy if exists "Users can submit own seller application" on public.seller_applications;
create policy "Users can submit own seller application"
on public.seller_applications for insert to authenticated
with check (auth.uid() = user_id);

drop policy if exists "Sellers can read own products" on public.products;
create policy "Sellers can read own products"
on public.products for select to authenticated
using (auth.uid() = seller_id);

drop policy if exists "Anyone can view active products" on public.products;
create policy "Anyone can view active products"
on public.products for select to anon, authenticated
using (status = 'active');

drop policy if exists "Approved sellers can add products" on public.products;
create policy "Approved sellers can add products"
on public.products for insert to authenticated
with check (
  auth.uid() = seller_id
  and exists (
    select 1 from public.seller_applications sa
    where sa.user_id = auth.uid() and sa.status = 'approved'
  )
);

drop policy if exists "Sellers can update own pending products" on public.products;
create policy "Sellers can update own pending products"
on public.products for update to authenticated
using (auth.uid() = seller_id and status = 'pending')
with check (
  auth.uid() = seller_id
  and status = 'pending'
  and exists (
    select 1 from public.seller_applications sa
    where sa.user_id = auth.uid() and sa.status = 'approved'
  )
);

drop policy if exists "Sellers can delete own products" on public.products;
create policy "Sellers can delete own products"
on public.products for delete to authenticated
using (auth.uid() = seller_id);

-- Create a customer profile automatically when a new user signs up.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, full_name, phone, account_type)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'full_name', ''),
    coalesce(new.raw_user_meta_data ->> 'phone', ''),
    'customer'
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.handle_new_user();
