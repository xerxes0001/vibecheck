-- create table public.not_real (id int);
/* create policy bad on public.orders for update using (true); */
select 'create table public.also_not_real (id int)' as text;

create table private.audit_events (
  id bigint primary key
);
