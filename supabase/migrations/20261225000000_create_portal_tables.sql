create table public.applications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  form_type text not null check (form_type in ('member', 'coordinator')),
  answers jsonb not null default '{}'::jsonb,
  status text not null default 'Received'
    check (status in ('Received', 'Under review', 'Interview', 'Accepted', 'Not accepted')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (user_id, form_type)
);

create table public.questions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  question text not null check (length(trim(question)) between 1 and 4000),
  reply text not null default '',
  created_at timestamptz not null default now()
);

alter table public.applications enable row level security;
alter table public.questions enable row level security;

grant usage on schema public to authenticated;
grant select, insert, update on public.applications to authenticated;
grant select, insert, update on public.questions to authenticated;

create policy "Users and club admin can view applications"
  on public.applications for select to authenticated
  using (
    auth.uid() = user_id
    or lower(coalesce(auth.jwt() ->> 'email', '')) = 'nuon.sclub@gmail.com'
  );

create policy "Users can submit their own applications"
  on public.applications for insert to authenticated
  with check (auth.uid() = user_id);

create policy "Users and club admin can update applications"
  on public.applications for update to authenticated
  using (
    auth.uid() = user_id
    or lower(coalesce(auth.jwt() ->> 'email', '')) = 'nuon.sclub@gmail.com'
  )
  with check (
    auth.uid() = user_id
    or lower(coalesce(auth.jwt() ->> 'email', '')) = 'nuon.sclub@gmail.com'
  );

create policy "Users and club admin can view questions"
  on public.questions for select to authenticated
  using (
    auth.uid() = user_id
    or lower(coalesce(auth.jwt() ->> 'email', '')) = 'nuon.sclub@gmail.com'
  );

create policy "Users can submit their own questions"
  on public.questions for insert to authenticated
  with check (auth.uid() = user_id);

create policy "Only club admin can update questions"
  on public.questions for update to authenticated
  using (lower(coalesce(auth.jwt() ->> 'email', '')) = 'nuon.sclub@gmail.com')
  with check (lower(coalesce(auth.jwt() ->> 'email', '')) = 'nuon.sclub@gmail.com');

create or replace function public.guard_application_changes()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if lower(coalesce(auth.jwt() ->> 'email', '')) <> 'nuon.sclub@gmail.com' then
    if tg_op = 'INSERT' then
      if auth.uid() is null or new.user_id <> auth.uid() then
        raise exception 'Applications may only be created for the signed-in user';
      end if;
      new.status := 'Received';
      new.created_at := now();
    else
      if new.user_id <> old.user_id or new.form_type <> old.form_type then
        raise exception 'Application owner and type cannot be changed';
      end if;
      new.status := old.status;
      new.created_at := old.created_at;
    end if;
  end if;
  new.updated_at := now();
  return new;
end;
$$;

create trigger guard_application_changes
  before insert or update on public.applications
  for each row execute function public.guard_application_changes();

create or replace function public.guard_question_changes()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if lower(coalesce(auth.jwt() ->> 'email', '')) <> 'nuon.sclub@gmail.com' then
    if tg_op = 'INSERT' then
      if auth.uid() is null or new.user_id <> auth.uid() then
        raise exception 'Questions may only be created for the signed-in user';
      end if;
      new.reply := '';
      new.created_at := now();
    else
      raise exception 'Only the club admin may update questions';
    end if;
  end if;
  return new;
end;
$$;

create trigger guard_question_changes
  before insert or update on public.questions
  for each row execute function public.guard_question_changes();
