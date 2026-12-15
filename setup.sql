-- ระบบแจ้งซ่อม แผนกคอมพิวเตอร์ : สคริปต์สร้างฐานข้อมูล Supabase
-- รันใน SQL Editor ทีละส่วน (หรือทั้งไฟล์ก็ได้)

-- 1) ส่วนขยายสำหรับเข้ารหัสรหัสผ่าน
create extension if not exists pgcrypto with schema extensions;

-- 2) ตาราง repairs
create table if not exists public.repairs (
  id          bigint generated always as identity primary key,
  created_at  timestamptz not null default now(),
  reporter    text not null check (length(trim(reporter)) > 0),
  room        text not null check (length(trim(room)) > 0),
  device      text not null check (length(trim(device)) > 0),
  problem     text not null check (length(trim(problem)) > 0),
  status      text not null default 'รอดำเนินการ'
              check (status in ('รอดำเนินการ','กำลังซ่อม','รออะไหล่','ซ่อมเสร็จ')),
  note        text
);

-- 3) ตาราง users
create table if not exists public.users (
  id             bigint generated always as identity primary key,
  username       text not null unique,
  password_hash  text not null,
  role           text not null check (role in ('admin','tech'))
);

-- 4) เพิ่มผู้ใช้ (รหัสผ่านถูกเข้ารหัสด้วย bcrypt)
insert into public.users (username, password_hash, role) values
  ('admin', extensions.crypt('admin123', extensions.gen_salt('bf')), 'admin'),
  ('tech',  extensions.crypt('123456',  extensions.gen_salt('bf')), 'tech')
on conflict (username) do nothing;

-- 5) ฟังก์ชัน login ให้เว็บเรียกผ่าน rpc
create or replace function public.login(p_username text, p_password text)
returns table (username text, role text)
language sql security definer set search_path = '' as $$
  select u.username, u.role
  from public.users u
  where u.username = p_username
    and u.password_hash = extensions.crypt(p_password, u.password_hash);
$$;
revoke all on function public.login(text, text) from public;
grant execute on function public.login(text, text) to anon;

-- 6) RLS ทุกตาราง
alter table public.repairs enable row level security;
alter table public.users   enable row level security;

-- users: ไม่ให้สิทธิ์ anon และไม่มี policy = เว็บอ่านตรงไม่ได้
revoke all on public.users from anon, authenticated;

-- repairs: GRANT + Policy
grant select, insert, update, delete on public.repairs to anon;

create policy "read_repairs"   on public.repairs for select to anon using (true);
create policy "add_repairs"    on public.repairs for insert to anon with check (true);
create policy "update_repairs" on public.repairs for update to anon using (true) with check (true);
create policy "delete_repairs" on public.repairs for delete to anon using (true);
