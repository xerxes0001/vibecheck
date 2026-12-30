create table public.orders (
  id uuid primary key,
  user_id uuid not null
);

alter table public.orders enable row level security;

create policy orders_update on public.orders
  for update using (auth.uid() = user_id);

create policy orders_read on public.orders
  for select using (true);
