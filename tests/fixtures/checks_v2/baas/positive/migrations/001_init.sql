create table public.profiles (
  id uuid primary key,
  bio text
);

create table public.orders (
  id uuid primary key,
  user_id uuid not null
);

alter table public.orders enable row level security;

create policy orders_update on public.orders
  for update using (true);

create policy orders_read on public.orders
  for select using (true);
