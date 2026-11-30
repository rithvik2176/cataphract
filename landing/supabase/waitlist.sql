-- Run once in Supabase: Dashboard -> SQL Editor -> New query -> paste -> Run.
-- Creates the table the Vercel function writes waitlist sign-ups into.

create table if not exists public.waitlist_signups (
  id          bigint generated always as identity primary key,
  email       text not null,
  placement   text,                       -- which form on the page: 'hero' or 'footer'
  referrer    text,
  user_agent  text,
  created_at  timestamptz not null default now(),
  constraint waitlist_signups_email_format check (email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$' and length(email) <= 254)
);

-- One row per address, case-insensitively.
create unique index if not exists waitlist_signups_email_unique on public.waitlist_signups (lower(email));

-- Row level security on, with no policies: the public (anon) key can neither read nor write this table.
-- Only the server-side function, using the service-role key, can insert. Nobody can list your sign-ups from the browser.
alter table public.waitlist_signups enable row level security;
