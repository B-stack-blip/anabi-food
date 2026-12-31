-- ANABI seller dashboard: product stock and secure product image uploads
alter table public.products
  add column if not exists stock_quantity integer not null default 0
  check (stock_quantity >= 0);

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('product-images', 'product-images', true, 5242880, array['image/jpeg','image/png','image/webp'])
on conflict (id) do update
set public = excluded.public,
    file_size_limit = excluded.file_size_limit,
    allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "Public can view ANABI product images" on storage.objects;
create policy "Public can view ANABI product images"
on storage.objects for select
to anon, authenticated
using (bucket_id = 'product-images');

drop policy if exists "Approved ANABI sellers upload product images" on storage.objects;
create policy "Approved ANABI sellers upload product images"
on storage.objects for insert
to authenticated
with check (
  bucket_id = 'product-images'
  and (storage.foldername(name))[1] = (select auth.uid())::text
  and exists (
    select 1 from public.seller_applications sa
    where sa.user_id = (select auth.uid()) and sa.status = 'approved'
  )
);

drop policy if exists "Approved ANABI sellers update own product images" on storage.objects;
create policy "Approved ANABI sellers update own product images"
on storage.objects for update
to authenticated
using (
  bucket_id = 'product-images'
  and (storage.foldername(name))[1] = (select auth.uid())::text
)
with check (
  bucket_id = 'product-images'
  and (storage.foldername(name))[1] = (select auth.uid())::text
);

drop policy if exists "Approved ANABI sellers delete own product images" on storage.objects;
create policy "Approved ANABI sellers delete own product images"
on storage.objects for delete
to authenticated
using (
  bucket_id = 'product-images'
  and (storage.foldername(name))[1] = (select auth.uid())::text
);
