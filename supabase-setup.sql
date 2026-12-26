-- Run this script in the Supabase SQL Editor.

create table if not exists public.profiles (
    id uuid primary key references auth.users (id) on delete cascade,
    first_name text not null,
    last_name text not null,
    username text not null,
    email text not null,
    avatar_url text,
    cover_url text,
    cover_position text default '50%',
    bio text,
    location text,
    role text default 'Donor',
    social_links jsonb default '[]'::jsonb,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    constraint profiles_username_format check (username ~ '^[a-z0-9_-]{1,40}$')
);

alter table public.profiles
    add column if not exists cover_url text,
    add column if not exists cover_position text default '50%',
    add column if not exists bio text,
    add column if not exists location text,
    add column if not exists role text default 'Donor',
    add column if not exists social_links jsonb default '[]'::jsonb,
    add column if not exists updated_at timestamptz not null default now();

create unique index if not exists profiles_username_unique_idx
    on public.profiles (lower(username));

alter table public.profiles enable row level security;

revoke all on table public.profiles from anon, authenticated;
revoke update (role) on table public.profiles from public, anon, authenticated;
grant select on table public.profiles to authenticated;
grant update (
    first_name,
    last_name,
    username,
    email,
    avatar_url,
    cover_url,
    cover_position,
    bio,
    location,
    social_links,
    updated_at
)
    on table public.profiles to authenticated;
grant insert (id, first_name, last_name, username, email, avatar_url, cover_url, cover_position, bio, location, social_links, updated_at)
    on table public.profiles to authenticated;
grant select (id, first_name, last_name, username, avatar_url, bio, location, social_links)
    on table public.profiles to anon;

drop policy if exists "Users can read their own profile" on public.profiles;
drop policy if exists "Authenticated users can read profiles" on public.profiles;
create policy "Authenticated users can read profiles"
    on public.profiles
    for select
    to authenticated
    using (true);

drop policy if exists "Anonymous users can read public profile fields" on public.profiles;
create policy "Anonymous users can read public profile fields"
    on public.profiles
    for select
    to anon
    using (true);

drop policy if exists "Users can update their own profile" on public.profiles;
create policy "Users can update their own profile"
    on public.profiles
    for update
    to authenticated
    using ((select auth.uid()) = id)
    with check ((select auth.uid()) = id);

drop policy if exists "Users can insert their own profile" on public.profiles;
create policy "Users can insert their own profile"
    on public.profiles
    for insert
    to authenticated
    with check ((select auth.uid()) = id);

create or replace function public.is_username_available(candidate_username text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
    select coalesce(
        normalized.username ~ '^[a-z0-9_-]{1,40}$'
        and not exists (
            select 1
            from public.profiles as profile
            where lower(profile.username) = normalized.username
        ),
        false
    )
    from (
        select lower(regexp_replace(
            trim(both '@' from candidate_username),
            '[^a-zA-Z0-9_-]',
            '',
            'g'
        )) as username
    ) as normalized;
$function$;

revoke all on function public.is_username_available(text) from public;
grant execute on function public.is_username_available(text) to anon, authenticated;

create or replace function public.create_profile_for_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
begin
    insert into public.profiles (
        id,
        first_name,
        last_name,
        username,
        email,
        avatar_url
    )
    values (
        new.id,
        coalesce(new.raw_user_meta_data ->> 'first_name', ''),
        coalesce(new.raw_user_meta_data ->> 'last_name', ''),
        lower(regexp_replace(
            coalesce(
                new.raw_user_meta_data ->> 'username',
                split_part(coalesce(new.email, ''), '@', 1)
            ),
            '[^a-zA-Z0-9_-]',
            '',
            'g'
        )),
        coalesce(new.email, ''),
        nullif(new.raw_user_meta_data ->> 'avatar_url', '')
    )
    on conflict (id) do nothing;

    return new;
end;
$function$;

revoke all on function public.create_profile_for_new_user() from public;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
    after insert on auth.users
    for each row execute procedure public.create_profile_for_new_user();

create table if not exists public.follows (
    follower_id uuid not null references public.profiles (id) on delete cascade,
    following_id uuid not null references public.profiles (id) on delete cascade,
    created_at timestamptz not null default now(),
    primary key (follower_id, following_id),
    constraint follows_cannot_follow_self check (follower_id <> following_id)
);

alter table public.follows enable row level security;
revoke all on table public.follows from anon, authenticated;
grant select, insert, delete on table public.follows to authenticated;

drop policy if exists "Authenticated users can read follows" on public.follows;
create policy "Authenticated users can read follows"
    on public.follows
    for select
    to authenticated
    using (true);

drop policy if exists "Users can follow from their own account" on public.follows;
create policy "Users can follow from their own account"
    on public.follows
    for insert
    to authenticated
    with check (
        follower_id = (select auth.uid())
        and follower_id <> following_id
    );

drop policy if exists "Users can unfollow from their own account" on public.follows;
create policy "Users can unfollow from their own account"
    on public.follows
    for delete
    to authenticated
    using (follower_id = (select auth.uid()));

create index if not exists follows_following_id_idx
    on public.follows (following_id);

create table if not exists public.organizations (
    id uuid primary key default gen_random_uuid(),
    creator_id uuid not null references public.profiles (id) on delete cascade,
    name text not null,
    org_type text not null default 'ngo',
    country text,
    website text,
    handle text not null,
    tax_id text,
    mission text not null default '',
    description text,
    contact_info jsonb not null default '{}'::jsonb,
    social_links jsonb not null default '{}'::jsonb,
    logo_url text,
    cover_url text,
    verification_status text not null default 'pending'
        check (verification_status in ('pending', 'verified', 'rejected')),
    official_group_id uuid references public.groups (id) on delete set null,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    constraint organizations_mission_length check (char_length(mission) <= 300)
);

alter table public.organizations
    add column if not exists creator_id uuid references public.profiles (id) on delete cascade,
    add column if not exists name text,
    add column if not exists org_type text default 'ngo',
    add column if not exists country text,
    add column if not exists website text,
    add column if not exists handle text,
    add column if not exists tax_id text,
    add column if not exists mission text default '',
    add column if not exists description text,
    add column if not exists contact_info jsonb not null default '{}'::jsonb,
    add column if not exists social_links jsonb not null default '{}'::jsonb,
    add column if not exists logo_url text,
    add column if not exists cover_url text,
    add column if not exists verification_status text not null default 'pending',
    add column if not exists created_at timestamptz not null default now(),
    add column if not exists updated_at timestamptz not null default now(),
    add column if not exists official_group_id uuid references public.groups (id) on delete set null;

create unique index if not exists organizations_handle_unique_idx
    on public.organizations (lower(handle));
create index if not exists organizations_creator_id_idx
    on public.organizations (creator_id);
create index if not exists organizations_official_group_id_idx
    on public.organizations (official_group_id);

create table if not exists public.groups (
    id uuid primary key default gen_random_uuid(),
    creator_id uuid not null references public.profiles (id) on delete cascade,
    organization_id uuid references public.organizations (id) on delete set null,
    name text not null,
    handle text not null,
    description text not null default '',
    category text not null default 'community',
    language text not null default 'es',
    country text,
    privacy text not null default 'public' check (privacy in ('public', 'private')),
    is_hidden boolean not null default false,
    status text not null default 'approved' check (status in ('pending', 'approved', 'rejected')),
    invite_code text,
    avatar_url text,
    cover_url text,
    channels jsonb not null default '{}'::jsonb,
    is_official boolean not null default false,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    constraint groups_description_length check (char_length(description) <= 300)
);

alter table public.groups
    add column if not exists creator_id uuid references public.profiles (id) on delete cascade,
    add column if not exists organization_id uuid references public.organizations (id) on delete set null,
    add column if not exists name text,
    add column if not exists handle text,
    add column if not exists description text not null default '',
    add column if not exists category text not null default 'community',
    add column if not exists country text,
    add column if not exists language text not null default 'es',
    add column if not exists privacy text not null default 'public',
    add column if not exists is_hidden boolean not null default false,
    add column if not exists status text not null default 'approved',
    add column if not exists invite_code text,
    add column if not exists avatar_url text,
    add column if not exists cover_url text,
    add column if not exists channels jsonb not null default '{}'::jsonb,
    add column if not exists created_at timestamptz not null default now(),
    add column if not exists updated_at timestamptz not null default now(),
    add column if not exists is_official boolean not null default false;

create unique index if not exists groups_handle_unique_idx
    on public.groups (lower(handle));
create index if not exists groups_creator_id_idx
    on public.groups (creator_id);
create index if not exists groups_organization_id_idx
    on public.groups (organization_id);
-- Partial unique index: only one official group per organization
create unique index if not exists groups_one_official_per_org_idx
    on public.groups (organization_id)
    where is_official = true;

create table if not exists public.group_members (
    group_id uuid not null references public.groups (id) on delete cascade,
    user_id uuid not null references public.profiles (id) on delete cascade,
    role text not null default 'member',
    status text not null default 'active' check (status in ('active', 'pending', 'rejected')),
    title text,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    primary key (group_id, user_id)
);

alter table public.group_members
    add column if not exists group_id uuid references public.groups (id) on delete cascade,
    add column if not exists user_id uuid references public.profiles (id) on delete cascade,
    add column if not exists role text not null default 'member',
    add column if not exists status text not null default 'active',
    add column if not exists title text,
    add column if not exists created_at timestamptz not null default now(),
    add column if not exists updated_at timestamptz not null default now();

create table if not exists public.organization_members (
    organization_id uuid not null references public.organizations (id) on delete cascade,
    user_id uuid not null references public.profiles (id) on delete cascade,
    role text not null default 'member',
    status text not null default 'active' check (status in ('active', 'pending', 'rejected')),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    primary key (organization_id, user_id)
);

alter table public.organization_members
    add column if not exists organization_id uuid references public.organizations (id) on delete cascade,
    add column if not exists user_id uuid references public.profiles (id) on delete cascade,
    add column if not exists role text not null default 'member',
    add column if not exists status text not null default 'active',
    add column if not exists created_at timestamptz not null default now(),
    add column if not exists updated_at timestamptz not null default now();

create table if not exists public.organization_leaders (
    id uuid primary key default gen_random_uuid(),
    organization_id uuid not null references public.organizations (id) on delete cascade,
    user_id uuid not null references public.profiles (id) on delete cascade,
    position_role text not null,
    status text not null default 'pending' check (status in ('pending', 'accepted', 'rejected')),
    invited_by uuid not null references public.profiles (id) on delete cascade,
    verified_identity boolean not null default false,
    verified_at timestamptz,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    unique (organization_id, user_id)
);

alter table public.organization_leaders
    add column if not exists organization_id uuid references public.organizations (id) on delete cascade,
    add column if not exists user_id uuid references public.profiles (id) on delete cascade,
    add column if not exists position_role text,
    add column if not exists status text not null default 'pending',
    add column if not exists invited_by uuid references public.profiles (id) on delete cascade,
    add column if not exists verified_identity boolean not null default false,
    add column if not exists verified_at timestamptz,
    add column if not exists created_at timestamptz not null default now(),
    add column if not exists updated_at timestamptz not null default now();

create index if not exists organization_leaders_org_status_idx
    on public.organization_leaders (organization_id, status);
create index if not exists organization_members_user_role_idx
    on public.organization_members (user_id, role);

create table if not exists public.group_alliances (
    id uuid primary key default gen_random_uuid(),
    requester_group_id uuid not null references public.groups (id) on delete cascade,
    target_group_id uuid references public.groups (id) on delete cascade,
    target_organization_id uuid references public.organizations (id) on delete cascade,
    status text not null default 'pending' check (status in ('pending', 'accepted', 'rejected')),
    created_by uuid not null references public.profiles (id) on delete cascade,
    message text,
    created_at timestamptz not null default now(),
    constraint group_alliances_single_target check (
        (target_group_id is not null and target_organization_id is null)
        or (target_group_id is null and target_organization_id is not null)
    ),
    constraint group_alliances_no_self_target check (
        target_group_id is null or target_group_id <> requester_group_id
    ),
    constraint group_alliances_message_length check (message is null or char_length(message) <= 2500)
);

alter table public.group_alliances
    add column if not exists requester_group_id uuid references public.groups (id) on delete cascade,
    add column if not exists target_group_id uuid references public.groups (id) on delete cascade,
    add column if not exists target_organization_id uuid references public.organizations (id) on delete cascade,
    add column if not exists status text not null default 'pending',
    add column if not exists created_by uuid references public.profiles (id) on delete cascade,
    add column if not exists message text,
    add column if not exists created_at timestamptz not null default now();

create table if not exists public.posts (
    id uuid primary key default gen_random_uuid(),
    author_id uuid not null references public.profiles (id) on delete cascade,
    group_id uuid references public.groups (id) on delete set null,
    organization_id uuid references public.organizations (id) on delete set null,
    content text not null,
    media_url text,
    media_type text check (media_type is null or media_type in ('image', 'video')),
    is_official_update boolean not null default false,
    dispatch_kind text check (dispatch_kind in ('announcement', 'progress', 'milestone')),
    dispatch_title text,
    dispatch_pinned boolean not null default false,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    constraint posts_content_length check (char_length(content) <= 1000)
);

alter table public.posts
    add column if not exists author_id uuid references public.profiles (id) on delete cascade,
    add column if not exists group_id uuid references public.groups (id) on delete set null,
    add column if not exists organization_id uuid references public.organizations (id) on delete set null,
    add column if not exists content text,
    add column if not exists media_url text,
    add column if not exists media_type text,
    add column if not exists is_official_update boolean not null default false,
    add column if not exists dispatch_kind text check (dispatch_kind in ('announcement', 'progress', 'milestone')),
    add column if not exists dispatch_title text,
    add column if not exists dispatch_pinned boolean not null default false,
    add column if not exists created_at timestamptz not null default now(),
    add column if not exists updated_at timestamptz not null default now();

create index if not exists posts_group_created_at_idx
    on public.posts (group_id, created_at desc);
create index if not exists posts_author_created_at_idx
    on public.posts (author_id, created_at desc);
create index if not exists posts_group_official_pinned_idx
    on public.posts (group_id, is_official_update, dispatch_pinned desc, created_at desc)
    where is_official_update = true;

create table if not exists public.post_likes (
    post_id uuid not null references public.posts (id) on delete cascade,
    user_id uuid not null references public.profiles (id) on delete cascade,
    created_at timestamptz not null default now(),
    primary key (post_id, user_id)
);

alter table public.post_likes
    add column if not exists post_id uuid references public.posts (id) on delete cascade,
    add column if not exists user_id uuid references public.profiles (id) on delete cascade,
    add column if not exists created_at timestamptz not null default now();

create table if not exists public.post_comments (
    id uuid primary key default gen_random_uuid(),
    post_id uuid not null references public.posts (id) on delete cascade,
    author_id uuid not null references public.profiles (id) on delete cascade,
    content text not null,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    constraint post_comments_content_length check (char_length(content) <= 1500)
);

alter table public.post_comments
    add column if not exists post_id uuid references public.posts (id) on delete cascade,
    add column if not exists author_id uuid references public.profiles (id) on delete cascade,
    add column if not exists content text,
    add column if not exists created_at timestamptz not null default now(),
    add column if not exists updated_at timestamptz not null default now();

create index if not exists post_comments_post_created_at_idx
    on public.post_comments (post_id, created_at);

create table if not exists public.projects (
    id uuid primary key default gen_random_uuid(),
    creator_id uuid not null references public.profiles (id) on delete cascade,
    organization_id uuid references public.organizations (id) on delete set null,
    group_id uuid references public.groups (id) on delete set null,
    title text not null,
    country text,
    project_type text not null default 'fundraising'
        check (project_type in ('fundraising', 'volunteer_recruitment')),
    donation_url text,
    volunteer_roles jsonb not null default '[]'::jsonb,
    cover_url text,
    description text not null default '',
    status text not null default 'active' check (status in ('active', 'paused', 'completed', 'rejected')),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    constraint projects_description_length check (char_length(description) <= 2000)
);

alter table public.projects
    add column if not exists creator_id uuid references public.profiles (id) on delete cascade,
    add column if not exists organization_id uuid references public.organizations (id) on delete set null,
    add column if not exists group_id uuid references public.groups (id) on delete set null,
    add column if not exists title text,
    add column if not exists country text,
    add column if not exists project_type text not null default 'fundraising',
    add column if not exists donation_url text,
    add column if not exists volunteer_roles jsonb not null default '[]'::jsonb,
    add column if not exists cover_url text,
    add column if not exists description text not null default '',
    add column if not exists status text not null default 'active',
    add column if not exists created_at timestamptz not null default now(),
    add column if not exists updated_at timestamptz not null default now();

create index if not exists projects_status_created_at_idx
    on public.projects (status, created_at desc);
create index if not exists projects_group_id_idx
    on public.projects (group_id);
create index if not exists projects_organization_id_idx
    on public.projects (organization_id);

create table if not exists public.project_applications (
    id uuid primary key default gen_random_uuid(),
    project_id uuid not null references public.projects (id) on delete cascade,
    user_id uuid not null references public.profiles (id) on delete cascade,
    role_title text not null default '',
    message text not null default '',
    status text not null default 'pending' check (status in ('pending', 'accepted', 'rejected')),
    created_at timestamptz not null default now(),
    unique (project_id, user_id)
);

alter table public.project_applications
    add column if not exists project_id uuid references public.projects (id) on delete cascade,
    add column if not exists user_id uuid references public.profiles (id) on delete cascade,
    add column if not exists role_title text not null default '',
    add column if not exists message text not null default '',
    add column if not exists status text not null default 'pending',
    add column if not exists created_at timestamptz not null default now();

create table if not exists public.saved_projects (
    project_id uuid not null references public.projects (id) on delete cascade,
    user_id uuid not null references public.profiles (id) on delete cascade,
    created_at timestamptz not null default now(),
    primary key (project_id, user_id)
);

alter table public.saved_projects
    add column if not exists project_id uuid references public.projects (id) on delete cascade,
    add column if not exists user_id uuid references public.profiles (id) on delete cascade,
    add column if not exists created_at timestamptz not null default now();

create table if not exists public.events (
    id uuid primary key default gen_random_uuid(),
    creator_id uuid not null references public.profiles (id) on delete cascade,
    group_id uuid references public.groups (id) on delete set null,
    organization_id uuid references public.organizations (id) on delete set null,
    title text not null,
    event_date timestamptz not null,
    location_format text not null,
    country text,
    cover_url text,
    additional_photo_url text,
    description text,
    status text not null default 'upcoming' check (status in ('upcoming', 'completed', 'cancelled')),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    constraint events_description_length check (description is null or char_length(description) <= 500)
);

alter table public.events
    add column if not exists creator_id uuid references public.profiles (id) on delete cascade,
    add column if not exists group_id uuid references public.groups (id) on delete set null,
    add column if not exists organization_id uuid references public.organizations (id) on delete set null,
    add column if not exists title text,
    add column if not exists event_date timestamptz,
    add column if not exists location_format text,
    add column if not exists country text,
    add column if not exists cover_url text,
    add column if not exists additional_photo_url text,
    add column if not exists description text,
    add column if not exists status text not null default 'upcoming',
    add column if not exists created_at timestamptz not null default now(),
    add column if not exists updated_at timestamptz not null default now();

create index if not exists events_status_event_date_idx
    on public.events (status, event_date);

create table if not exists public.event_attendees (
    event_id uuid not null references public.events (id) on delete cascade,
    user_id uuid not null references public.profiles (id) on delete cascade,
    created_at timestamptz not null default now(),
    primary key (event_id, user_id)
);

alter table public.event_attendees
    add column if not exists event_id uuid references public.events (id) on delete cascade,
    add column if not exists user_id uuid references public.profiles (id) on delete cascade,
    add column if not exists created_at timestamptz not null default now();

create table if not exists public.saved_events (
    event_id uuid not null references public.events (id) on delete cascade,
    user_id uuid not null references public.profiles (id) on delete cascade,
    created_at timestamptz not null default now(),
    primary key (event_id, user_id)
);

alter table public.saved_events
    add column if not exists event_id uuid references public.events (id) on delete cascade,
    add column if not exists user_id uuid references public.profiles (id) on delete cascade,
    add column if not exists created_at timestamptz not null default now();

create table if not exists public.connections (
    id uuid primary key default gen_random_uuid(),
    requester_id uuid not null references public.profiles (id) on delete cascade,
    addressee_id uuid not null references public.profiles (id) on delete cascade,
    status text not null default 'pending'
        check (status in ('pending', 'accepted', 'rejected')),
    created_at timestamptz not null default now(),
    constraint connections_cannot_connect_self check (requester_id <> addressee_id)
);

alter table public.connections
    add column if not exists requester_id uuid references public.profiles (id) on delete cascade,
    add column if not exists addressee_id uuid references public.profiles (id) on delete cascade,
    add column if not exists status text not null default 'pending',
    add column if not exists created_at timestamptz not null default now();

create table if not exists public.conversations (
    id uuid primary key default gen_random_uuid(),
    participant_one uuid not null references public.profiles (id) on delete cascade,
    participant_two uuid not null references public.profiles (id) on delete cascade,
    organization_id uuid references public.organizations (id) on delete set null,
    last_message text not null default '',
    last_message_at timestamptz not null default now(),
    created_at timestamptz not null default now(),
    constraint conversations_distinct_participants check (participant_one <> participant_two)
);

alter table public.conversations
    add column if not exists participant_one uuid references public.profiles (id) on delete cascade,
    add column if not exists participant_two uuid references public.profiles (id) on delete cascade,
    add column if not exists organization_id uuid references public.organizations (id) on delete set null,
    add column if not exists last_message text not null default '',
    add column if not exists last_message_at timestamptz not null default now(),
    add column if not exists created_at timestamptz not null default now();

create index if not exists conversations_participant_one_idx
    on public.conversations (participant_one, last_message_at desc);
create index if not exists conversations_participant_two_idx
    on public.conversations (participant_two, last_message_at desc);

create table if not exists public.messages (
    id uuid primary key default gen_random_uuid(),
    conversation_id uuid not null references public.conversations (id) on delete cascade,
    sender_id uuid not null references public.profiles (id) on delete cascade,
    content text not null,
    is_read boolean not null default false,
    created_at timestamptz not null default now(),
    constraint messages_content_length check (char_length(content) <= 2000)
);

alter table public.messages
    add column if not exists conversation_id uuid references public.conversations (id) on delete cascade,
    add column if not exists sender_id uuid references public.profiles (id) on delete cascade,
    add column if not exists content text,
    add column if not exists is_read boolean not null default false,
    add column if not exists created_at timestamptz not null default now();

create table if not exists public.post_reports (
    id uuid primary key default gen_random_uuid(),
    reporter_id uuid not null references public.profiles (id) on delete cascade,
    post_id uuid not null references public.posts (id) on delete cascade,
    reason text not null default '',
    status text not null default 'pending',
    created_at timestamptz not null default now()
);

create index if not exists post_reports_post_id_idx
    on public.post_reports (post_id);

do $constraints$
begin
    if not exists (select 1 from pg_constraint where conname = 'organizations_mission_length' and conrelid = 'public.organizations'::regclass) then
        alter table public.organizations add constraint organizations_mission_length check (char_length(mission) <= 300);
    end if;
    if not exists (select 1 from pg_constraint where conname = 'groups_description_length' and conrelid = 'public.groups'::regclass) then
        alter table public.groups add constraint groups_description_length check (char_length(description) <= 300);
    end if;
    if not exists (select 1 from pg_constraint where conname = 'group_alliances_message_length' and conrelid = 'public.group_alliances'::regclass) then
        alter table public.group_alliances add constraint group_alliances_message_length check (message is null or char_length(message) <= 2500);
    end if;
    if not exists (select 1 from pg_constraint where conname = 'posts_content_length' and conrelid = 'public.posts'::regclass) then
        alter table public.posts add constraint posts_content_length check (char_length(content) <= 1000);
    end if;
    if not exists (select 1 from pg_constraint where conname = 'post_comments_content_length' and conrelid = 'public.post_comments'::regclass) then
        alter table public.post_comments add constraint post_comments_content_length check (char_length(content) <= 1500);
    end if;
    if not exists (select 1 from pg_constraint where conname = 'projects_description_length' and conrelid = 'public.projects'::regclass) then
        alter table public.projects add constraint projects_description_length check (char_length(description) <= 2000);
    end if;
    if not exists (select 1 from pg_constraint where conname = 'events_description_length' and conrelid = 'public.events'::regclass) then
        alter table public.events add constraint events_description_length check (description is null or char_length(description) <= 500);
    end if;
end;
$constraints$;

alter table public.organizations enable row level security;
alter table public.groups enable row level security;
alter table public.group_members enable row level security;
alter table public.organization_members enable row level security;
alter table public.organization_leaders enable row level security;
alter table public.group_members
    add column if not exists title text;

revoke all on table public.organizations, public.groups, public.group_members,
    public.organization_members, public.organization_leaders from anon, authenticated;
grant select on table public.organizations, public.groups to anon, authenticated;
grant select, insert, delete on table public.group_members to authenticated;
revoke update on table public.group_members from authenticated;
grant update (role, title) on table public.group_members to authenticated;
create index if not exists group_members_group_status_role_idx
    on public.group_members (group_id, status, role);
create index if not exists group_members_user_status_role_idx
    on public.group_members (user_id, status, role);

create or replace function public.is_group_admin(target_group_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
    select exists (
        select 1
        from public.groups as managed_group
        where managed_group.id = target_group_id
          and managed_group.creator_id = (select auth.uid())
    ) or exists (
        select 1
        from public.group_members as membership
        where membership.group_id = target_group_id
          and membership.user_id = (select auth.uid())
          and membership.status = 'active'
          and lower(membership.role) in ('owner', 'admin', 'administrator', 'leader')
    );
$function$;

revoke all on function public.is_group_admin(uuid) from public, anon;
grant execute on function public.is_group_admin(uuid) to authenticated;

create or replace function public.enforce_group_creation_limit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
declare
    existing_group_count integer;
    creator_is_admin boolean;
begin
    if new.creator_id is null then
        raise exception 'A group creator is required.';
    end if;

    perform pg_advisory_xact_lock(hashtextextended(new.creator_id::text, 0));

    select exists (
        select 1
        from public.profiles as creator_profile
        where creator_profile.id = new.creator_id
          and lower(trim(creator_profile.role)) = 'admin'
    )
    into creator_is_admin;

    if creator_is_admin then
        return new;
    end if;

    select count(*)::integer
    into existing_group_count
    from public.groups as creator_groups
    where creator_groups.creator_id = new.creator_id;

    if existing_group_count >= 1 then
        new.status := 'pending';
    end if;

    return new;
end;
$function$;

revoke all on function public.enforce_group_creation_limit() from public, anon, authenticated;
drop trigger if exists enforce_group_creation_limit on public.groups;
create trigger enforce_group_creation_limit
    before insert on public.groups
    for each row execute function public.enforce_group_creation_limit();

create or replace function public.is_organization_admin(target_organization_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
    select exists (
        select 1
        from public.organizations as managed_organization
        where managed_organization.id = target_organization_id
          and managed_organization.creator_id = (select auth.uid())
    ) or exists (
        select 1
        from public.organization_members as membership
        where membership.organization_id = target_organization_id
          and membership.user_id = (select auth.uid())
          and membership.status = 'active'
          and lower(membership.role) in ('owner', 'admin', 'administrator', 'leader')
    );
$function$;

revoke all on function public.is_organization_admin(uuid) from public, anon;
grant execute on function public.is_organization_admin(uuid) to authenticated;

grant insert (creator_id, name, org_type, country, website, handle, tax_id, mission, description, contact_info, social_links, logo_url, cover_url, verification_status)
    on table public.organizations to authenticated;
grant insert, delete on table public.groups to authenticated;
grant update (name, handle, description, category, country, language, privacy, is_hidden, invite_code, avatar_url, cover_url, channels, updated_at, status)
    on table public.groups to authenticated;
grant update (verification_status) on table public.organizations to authenticated;
grant select on table public.organization_members, public.organization_leaders to authenticated;
grant select (organization_id, user_id, role, status) on table public.organization_members to anon;
grant select (organization_id, user_id, position_role, status, verified_identity)
    on table public.organization_leaders to anon;
grant insert (organization_id, user_id, position_role, status, invited_by)
    on table public.organization_leaders to authenticated;
grant update (status, verified_identity, verified_at)
    on table public.organization_leaders to authenticated;
grant delete on table public.organization_leaders to authenticated;
grant insert, update, delete on table public.organization_members to authenticated;

drop policy if exists "Users can create organizations" on public.organizations;
create policy "Users can create organizations"
    on public.organizations
    for insert
    to authenticated
    with check (
        creator_id = (select auth.uid())
        and verification_status = 'pending'
    );

drop policy if exists "Organization creators and admins can read organizations" on public.organizations;
create policy "Organization creators and admins can read organizations"
    on public.organizations
    for select
    to authenticated
    using (
        creator_id = (select auth.uid())
        or exists (
            select 1
            from public.profiles as admin_profile
            where admin_profile.id = (select auth.uid())
              and lower(trim(admin_profile.role)) = 'admin'
        )
    );

drop policy if exists "Organization creators and admins can update organizations" on public.organizations;

drop policy if exists "Organization members can view membership" on public.organization_members;
create policy "Organization members can view membership"
    on public.organization_members
    for select
    to authenticated
    using (user_id = (select auth.uid()) or public.is_organization_admin(organization_id));

drop policy if exists "Public can view organization leadership memberships" on public.organization_members;
create policy "Public can view organization leadership memberships"
    on public.organization_members
    for select
    to anon, authenticated
    using (
        status = 'active'
        and lower(role) in ('owner', 'admin', 'administrator', 'leader')
    );

drop policy if exists "Organization admins can manage membership" on public.organization_members;
create policy "Organization admins can manage membership"
    on public.organization_members
    for all
    to authenticated
    using (public.is_organization_admin(organization_id))
    with check (public.is_organization_admin(organization_id));

drop policy if exists "Anyone can read accepted organization leaders" on public.organization_leaders;
create policy "Anyone can read accepted organization leaders"
    on public.organization_leaders
    for select
    to anon, authenticated
    using (status = 'accepted');

drop policy if exists "Organization admins can read all organization leaders" on public.organization_leaders;
create policy "Organization admins can read all organization leaders"
    on public.organization_leaders
    for select
    to authenticated
    using (public.is_organization_admin(organization_id) or user_id = (select auth.uid()));

drop policy if exists "Organization admins can invite leaders" on public.organization_leaders;
create policy "Organization admins can invite leaders"
    on public.organization_leaders
    for insert
    to authenticated
    with check (
        invited_by = (select auth.uid())
        and status = 'pending'
        and public.is_organization_admin(organization_id)
    );

drop policy if exists "Leaders can respond to their invitations" on public.organization_leaders;
create policy "Leaders can respond to their invitations"
    on public.organization_leaders
    for update
    to authenticated
    using (user_id = (select auth.uid()) and status = 'pending')
    with check (
        user_id = (select auth.uid())
        and status in ('accepted', 'rejected')
        and verified_identity = false
        and verified_at is null
    );

drop policy if exists "Organization admins can verify leaders" on public.organization_leaders;
create policy "Organization admins can verify leaders"
    on public.organization_leaders
    for update
    to authenticated
    using (public.is_organization_admin(organization_id))
    with check (public.is_organization_admin(organization_id));

drop policy if exists "Organization admins can remove leaders" on public.organization_leaders;
create policy "Organization admins can remove leaders"
    on public.organization_leaders
    for delete
    to authenticated
    using (public.is_organization_admin(organization_id));

drop policy if exists "Discover can read organizations" on public.organizations;
create policy "Discover can read organizations"
    on public.organizations
    for select
    to anon, authenticated
    using (true);

drop policy if exists "Admins can review pending organizations" on public.organizations;
create policy "Admins can review pending organizations"
    on public.organizations
    for update
    to authenticated
    using (
        verification_status = 'pending'
        and exists (
            select 1
            from public.profiles as admin_profile
            where admin_profile.id = (select auth.uid())
              and lower(trim(admin_profile.role)) = 'admin'
        )
    )
    with check (
        verification_status in ('verified', 'rejected')
        and exists (
            select 1
            from public.profiles as admin_profile
            where admin_profile.id = (select auth.uid())
              and lower(trim(admin_profile.role)) = 'admin'
        )
    );

drop policy if exists "Discover can read public groups" on public.groups;
create policy "Discover can read public groups"
    on public.groups
    for select
    to anon, authenticated
    using (privacy = 'public' and is_hidden = false and status = 'approved');

drop policy if exists "Admins can read all groups" on public.groups;
create policy "Admins can read all groups"
    on public.groups
    for select
    to authenticated
    using (
        exists (
            select 1
            from public.profiles as admin_profile
            where admin_profile.id = (select auth.uid())
              and lower(trim(admin_profile.role)) = 'admin'
        )
    );

drop policy if exists "Group creators and admins can create groups" on public.groups;
create policy "Group creators and admins can create groups"
    on public.groups
    for insert
    to authenticated
    with check (
        (creator_id = (select auth.uid()) and status in ('approved', 'pending'))
        or exists (
            select 1
            from public.profiles as admin_profile
            where admin_profile.id = (select auth.uid())
              and lower(trim(admin_profile.role)) = 'admin'
        )
    );

drop policy if exists "Group creators and admins can update groups" on public.groups;
create policy "Group creators and admins can update groups"
    on public.groups
    for update
    to authenticated
    using (
        public.is_group_admin(id)
        or exists (
            select 1
            from public.profiles as admin_profile
            where admin_profile.id = (select auth.uid())
              and lower(trim(admin_profile.role)) = 'admin'
        )
    )
    with check (
        public.is_group_admin(id)
        or exists (
            select 1
            from public.profiles as admin_profile
            where admin_profile.id = (select auth.uid())
              and lower(trim(admin_profile.role)) = 'admin'
        )
    );

create or replace function public.prevent_group_status_self_approval()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
begin
    if new.status is distinct from old.status
       and coalesce(auth.role(), '') = 'authenticated'
       and not exists (
           select 1
           from public.profiles as current_profile
           where current_profile.id = (select auth.uid())
             and lower(trim(current_profile.role)) = 'admin'
       ) then
        new.status := old.status;
    end if;
    return new;
end;
$function$;

revoke all on function public.prevent_group_status_self_approval() from public, anon, authenticated;
drop trigger if exists prevent_group_status_self_approval on public.groups;
create trigger prevent_group_status_self_approval
    before update on public.groups
    for each row execute function public.prevent_group_status_self_approval();

drop policy if exists "Group creators and admins can delete groups" on public.groups;
create policy "Group creators and admins can delete groups"
    on public.groups
    for delete
    to authenticated
    using (
        public.is_group_admin(id)
        or exists (
            select 1
            from public.profiles as admin_profile
            where admin_profile.id = (select auth.uid())
              and lower(trim(admin_profile.role)) = 'admin'
        )
    );

drop policy if exists "Group managers can read managed groups" on public.groups;
create policy "Group managers can read managed groups"
    on public.groups
    for select
    to authenticated
    using (public.is_group_admin(id));

drop policy if exists "Accepted alliance groups are visible" on public.groups;
create policy "Accepted alliance groups are visible"
    on public.groups
    for select
    to anon, authenticated
    using (
        exists (
            select 1
            from public.group_alliances as alliance
            where alliance.status = 'accepted'
              and (
                  alliance.requester_group_id = groups.id
                  or alliance.target_group_id = groups.id
              )
        )
    );

drop policy if exists "Users can view their own group memberships" on public.group_members;
create policy "Users can view their own group memberships"
    on public.group_members
    for select
    to authenticated
    using (
        user_id = (select auth.uid())
        or public.is_group_admin(group_id)
        or (
            status = 'active'
            and role in ('owner', 'admin', 'moderator')
            and exists (
                select 1
                from public.groups as visible_group
                where visible_group.id = group_members.group_id
                  and visible_group.privacy = 'public'
                  and visible_group.is_hidden = false
            )
        )
    );

drop policy if exists "Group admins can update active member roles" on public.group_members;
create policy "Group admins can update active member roles"
    on public.group_members
    for update
    to authenticated
    using (
        public.is_group_admin(group_id)
        and status = 'active'
        and role <> 'owner'
    )
    with check (
        public.is_group_admin(group_id)
        and status = 'active'
        and role in ('member', 'admin', 'moderator')
    );

drop policy if exists "Users can join public groups" on public.group_members;
create policy "Users can join public groups"
    on public.group_members
    for insert
    to authenticated
    with check (
        user_id = (select auth.uid())
        and status = 'active'
        and (
            (role = 'owner' and exists (
                select 1
                from public.groups as created_group
                where created_group.id = group_members.group_id
                  and created_group.creator_id = (select auth.uid())
            ))
            or (role = 'member' and exists (
                select 1
                from public.groups as discover_group
                where discover_group.id = group_members.group_id
                  and discover_group.privacy = 'public'
                  and discover_group.is_hidden = false
                  and discover_group.status = 'approved'
            ))
        )
    );

drop policy if exists "Users can leave their own groups" on public.group_members;
create policy "Users can leave their own groups"
    on public.group_members
    for delete
    to authenticated
    using (user_id = (select auth.uid()));

drop policy if exists "Group admins can remove memberships" on public.group_members;
create policy "Group admins can remove memberships"
    on public.group_members
    for delete
    to authenticated
    using (public.is_group_admin(group_id));

alter table public.posts enable row level security;
alter table public.post_likes enable row level security;
alter table public.post_comments enable row level security;
alter table public.projects enable row level security;
alter table public.project_applications enable row level security;
alter table public.saved_projects enable row level security;

revoke all on table public.posts, public.post_likes, public.post_comments from anon, authenticated;
grant select on table public.posts, public.post_comments to anon, authenticated;
grant insert, delete on table public.posts to authenticated;
grant select, insert, delete on table public.post_likes, public.post_comments to authenticated;
grant select on table public.projects to anon, authenticated;
grant insert on table public.projects to authenticated;
grant select, insert, delete on table public.project_applications, public.saved_projects to authenticated;

drop policy if exists "Anyone can read visible posts" on public.posts;
create policy "Anyone can read visible posts"
    on public.posts
    for select
    to anon, authenticated
    using (
        author_id = (select auth.uid())
        or (
            group_id is null
            and organization_id is null
        )
        or exists (
            select 1
            from public.groups as visible_group
            where visible_group.id = posts.group_id
              and visible_group.privacy = 'public'
              and visible_group.is_hidden = false
              and visible_group.status = 'approved'
        )
        or exists (
            select 1
            from public.organizations as visible_organization
            where visible_organization.id = posts.organization_id
              and visible_organization.verification_status = 'verified'
        )
    );

drop policy if exists "Users can create their own posts" on public.posts;
create policy "Users can create their own posts"
    on public.posts
    for insert
    to authenticated
    with check (
        author_id = (select auth.uid())
        and (
            group_id is null
            or public.is_group_admin(group_id)
            or exists (
                select 1
                from public.group_members as membership
                where membership.group_id = posts.group_id
                  and membership.user_id = (select auth.uid())
                  and membership.status = 'active'
            )
        )
        and (
            organization_id is null
            or public.is_organization_admin(organization_id)
        )
        and (
            -- Regular members can only create non-official posts
            is_official_update = false
            or (
                is_official_update = true
                and exists (
                    select 1
                    from public.group_members as membership
                    where membership.group_id = posts.group_id
                      and membership.user_id = (select auth.uid())
                      and membership.status = 'active'
                      and lower(membership.role) in ('owner', 'admin', 'moderator')
                )
            )
        )
    );

drop policy if exists "Authors and admins can delete posts" on public.posts;
create policy "Authors and admins can delete posts"
    on public.posts
    for delete
    to authenticated
    using (
        author_id = (select auth.uid())
        or exists (
            select 1
            from public.profiles as admin_profile
            where admin_profile.id = (select auth.uid())
              and lower(trim(admin_profile.role)) = 'admin'
        )
        or exists (
            select 1
            from public.group_members as membership
            where membership.group_id = posts.group_id
              and membership.user_id = (select auth.uid())
              and membership.status = 'active'
              and lower(membership.role) in ('owner', 'admin', 'moderator')
        )
    );

drop policy if exists "Authors and group admins can update posts" on public.posts;
create policy "Authors and group admins can update posts"
    on public.posts
    for update
    to authenticated
    using (
        author_id = (select auth.uid())
        or exists (
            select 1
            from public.profiles as admin_profile
            where admin_profile.id = (select auth.uid())
              and lower(trim(admin_profile.role)) = 'admin'
        )
        or exists (
            select 1
            from public.group_members as membership
            where membership.group_id = posts.group_id
              and membership.user_id = (select auth.uid())
              and membership.status = 'active'
              and lower(membership.role) in ('owner', 'admin', 'moderator')
        )
    )
    with check (
        author_id = (select auth.uid())
        or exists (
            select 1
            from public.profiles as admin_profile
            where admin_profile.id = (select auth.uid())
              and lower(trim(admin_profile.role)) = 'admin'
        )
        or exists (
            select 1
            from public.group_members as membership
            where membership.group_id = posts.group_id
              and membership.user_id = (select auth.uid())
              and membership.status = 'active'
              and lower(membership.role) in ('owner', 'admin', 'moderator')
        )
        and (
            -- Only owner/admin/moderator can change official update fields
            is_official_update = false
            or (
                is_official_update = true
                and exists (
                    select 1
                    from public.group_members as membership
                    where membership.group_id = posts.group_id
                      and membership.user_id = (select auth.uid())
                      and membership.status = 'active'
                      and lower(membership.role) in ('owner', 'admin', 'moderator')
                )
            )
        )
    );

drop policy if exists "Anyone can read likes on visible posts" on public.post_likes;
create policy "Anyone can read likes on visible posts"
    on public.post_likes
    for select
    to authenticated
    using (true);

drop policy if exists "Users can like posts as themselves" on public.post_likes;
create policy "Users can like posts as themselves"
    on public.post_likes
    for insert
    to authenticated
    with check (
        user_id = (select auth.uid())
        and exists (
            select 1
            from public.posts as liked_post
            where liked_post.id = post_likes.post_id
        )
    );

drop policy if exists "Users can remove their own likes" on public.post_likes;
create policy "Users can remove their own likes"
    on public.post_likes
    for delete
    to authenticated
    using (user_id = (select auth.uid()));

drop policy if exists "Anyone can read comments on visible posts" on public.post_comments;
create policy "Anyone can read comments on visible posts"
    on public.post_comments
    for select
    to anon, authenticated
    using (
        author_id = (select auth.uid())
        or exists (
            select 1
            from public.posts as visible_post
            where visible_post.id = post_comments.post_id
        )
    );

drop policy if exists "Users can comment as themselves" on public.post_comments;
create policy "Users can comment as themselves"
    on public.post_comments
    for insert
    to authenticated
    with check (
        author_id = (select auth.uid())
        and exists (
            select 1
            from public.posts as visible_post
            where visible_post.id = post_comments.post_id
        )
    );

drop policy if exists "Authors can delete their own comments" on public.post_comments;
create policy "Authors can delete their own comments"
    on public.post_comments
    for delete
    to authenticated
    using (
        author_id = (select auth.uid())
        or exists (
            select 1
            from public.profiles as admin_profile
            where admin_profile.id = (select auth.uid())
              and lower(trim(admin_profile.role)) = 'admin'
        )
    );

drop policy if exists "Anyone can read active projects" on public.projects;
create policy "Anyone can read active projects"
    on public.projects
    for select
    to anon, authenticated
    using (status = 'active' or creator_id = (select auth.uid()));

drop policy if exists "Authorized users can create projects" on public.projects;
create policy "Authorized users can create projects"
    on public.projects
    for insert
    to authenticated
    with check (
        creator_id = (select auth.uid())
        and (
            (group_id is null and organization_id is null)
            or (group_id is not null and public.is_group_admin(group_id))
            or (organization_id is not null and public.is_organization_admin(organization_id))
        )
    );

drop policy if exists "Users can read their own project applications" on public.project_applications;
create policy "Users can read their own project applications"
    on public.project_applications
    for select
    to authenticated
    using (user_id = (select auth.uid()));

drop policy if exists "Users can apply to projects as themselves" on public.project_applications;
create policy "Users can apply to projects as themselves"
    on public.project_applications
    for insert
    to authenticated
    with check (
        user_id = (select auth.uid())
        and exists (
            select 1
            from public.projects as open_project
            where open_project.id = project_applications.project_id
              and open_project.status = 'active'
              and open_project.project_type = 'volunteer_recruitment'
        )
    );

drop policy if exists "Users can view their saved projects" on public.saved_projects;
create policy "Users can view their saved projects"
    on public.saved_projects
    for select
    to authenticated
    using (user_id = (select auth.uid()));

drop policy if exists "Users can save projects for themselves" on public.saved_projects;
create policy "Users can save projects for themselves"
    on public.saved_projects
    for insert
    to authenticated
    with check (user_id = (select auth.uid()));

drop policy if exists "Users can remove their saved projects" on public.saved_projects;
create policy "Users can remove their saved projects"
    on public.saved_projects
    for delete
    to authenticated
    using (user_id = (select auth.uid()));

alter table public.group_alliances enable row level security;
alter table public.group_alliances
    add column if not exists message text;
revoke all on table public.group_alliances from anon, authenticated;
create index if not exists group_alliances_requester_status_idx
    on public.group_alliances (requester_group_id, status);
create index if not exists group_alliances_target_status_idx
    on public.group_alliances (target_group_id, status);
grant select (id, requester_group_id, target_group_id, target_organization_id, status, created_by, created_at)
    on table public.group_alliances to anon, authenticated;
grant select (message) on table public.group_alliances to authenticated;
grant insert (requester_group_id, target_group_id, target_organization_id, status, created_by, message)
    on table public.group_alliances to authenticated;
grant delete on table public.group_alliances to authenticated;
grant update (status) on table public.group_alliances to authenticated;

drop policy if exists "Anyone can view accepted group alliances" on public.group_alliances;
create policy "Anyone can view accepted group alliances"
    on public.group_alliances
    for select
    to anon, authenticated
    using (status = 'accepted');

drop policy if exists "Group admins can view alliance requests" on public.group_alliances;
create policy "Group admins can view alliance requests"
    on public.group_alliances
    for select
    to authenticated
    using (
        public.is_group_admin(requester_group_id)
        or (
            target_group_id is not null
            and public.is_group_admin(target_group_id)
        )
    );

drop policy if exists "Group admins can request alliances" on public.group_alliances;
create policy "Group admins can request alliances"
    on public.group_alliances
    for insert
    to authenticated
    with check (
        created_by = (select auth.uid())
        and status = 'pending'
        and requester_group_id is not null
        and (
            (target_group_id is not null and target_organization_id is null)
            or (target_group_id is null and target_organization_id is not null)
        )
        and public.is_group_admin(requester_group_id)
        and (target_group_id is null or target_group_id <> requester_group_id)
    );

drop policy if exists "Target group admins can decide alliance requests" on public.group_alliances;
create policy "Target group admins can decide alliance requests"
    on public.group_alliances
    for update
    to authenticated
    using (
        status = 'pending'
        and target_group_id is not null
        and public.is_group_admin(target_group_id)
    )
    with check (
        status in ('accepted', 'rejected')
        and target_group_id is not null
        and public.is_group_admin(target_group_id)
    );

drop policy if exists "Group admins can remove alliances" on public.group_alliances;
create policy "Group admins can remove alliances"
    on public.group_alliances
    for delete
    to authenticated
    using (
        public.is_group_admin(requester_group_id)
        or (
            target_group_id is not null
            and public.is_group_admin(target_group_id)
        )
    );

alter table public.connections enable row level security;
revoke all on table public.connections from anon, authenticated;
grant select, insert, delete on table public.connections to authenticated;
grant update (status) on table public.connections to authenticated;

drop policy if exists "Users can view their own connections" on public.connections;
create policy "Users can view their own connections"
    on public.connections
    for select
    to authenticated
    using (
        (select auth.uid()) = requester_id
        or (select auth.uid()) = addressee_id
    );

drop policy if exists "Users can create connection requests" on public.connections;
create policy "Users can create connection requests"
    on public.connections
    for insert
    to authenticated
    with check (
        requester_id = (select auth.uid())
        and status = 'pending'
        and requester_id <> addressee_id
    );

drop policy if exists "Users can update their own connection requests" on public.connections;
drop policy if exists "Addressees can decide pending connection requests" on public.connections;
create policy "Addressees can decide pending connection requests"
    on public.connections
    for update
    to authenticated
    using (
        (select auth.uid()) = addressee_id
        and status = 'pending'
    )
    with check (
        (select auth.uid()) = addressee_id
        and status in ('accepted', 'rejected')
    );

drop policy if exists "Users can delete their own connection requests" on public.connections;
create policy "Users can delete their own connection requests"
    on public.connections
    for delete
    to authenticated
    using (
        (select auth.uid()) = requester_id
        or (select auth.uid()) = addressee_id
    );

create index if not exists connections_requester_status_idx
    on public.connections (requester_id, status);
create index if not exists connections_addressee_status_idx
    on public.connections (addressee_id, status);

alter table public.post_reports enable row level security;
grant insert on table public.post_reports to authenticated;

drop policy if exists "Users can submit content reports" on public.post_reports;
create policy "Users can submit content reports"
    on public.post_reports
    for insert
    to authenticated
    with check (
        reporter_id = (select auth.uid())
        and status = 'pending'
    );

alter table public.conversations enable row level security;
alter table public.messages enable row level security;

revoke all on table public.conversations, public.messages from anon, authenticated;
grant select, insert on table public.conversations to authenticated;
grant update (last_message, last_message_at) on table public.conversations to authenticated;
grant select, insert on table public.messages to authenticated;
grant update (is_read) on table public.messages to authenticated;

drop policy if exists "Conversation participants can view conversations" on public.conversations;
create policy "Conversation participants can view conversations"
    on public.conversations
    for select
    to authenticated
    using (
        participant_one = (select auth.uid())
        or participant_two = (select auth.uid())
    );

drop policy if exists "Participants can create accepted conversations" on public.conversations;
create policy "Participants can create accepted conversations"
    on public.conversations
    for insert
    to authenticated
    with check (
        (
            participant_one = (select auth.uid())
            or participant_two = (select auth.uid())
        )
        and (
            exists (
                select 1
                from public.connections as accepted_connection
                where accepted_connection.status = 'accepted'
                  and (
                      (accepted_connection.requester_id = conversations.participant_one
                       and accepted_connection.addressee_id = conversations.participant_two)
                      or
                      (accepted_connection.requester_id = conversations.participant_two
                       and accepted_connection.addressee_id = conversations.participant_one)
                  )
            )
        )
    );

drop policy if exists "Conversation participants can update conversation previews" on public.conversations;
create policy "Conversation participants can update conversation previews"
    on public.conversations
    for update
    to authenticated
    using (
        participant_one = (select auth.uid())
        or participant_two = (select auth.uid())
    )
    with check (
        participant_one = (select auth.uid())
        or participant_two = (select auth.uid())
    );

drop policy if exists "Conversation participants can view messages" on public.messages;
create policy "Conversation participants can view messages"
    on public.messages
    for select
    to authenticated
    using (
        exists (
            select 1
            from public.conversations as inbox_conversation
            where inbox_conversation.id = messages.conversation_id
              and (
                  inbox_conversation.participant_one = (select auth.uid())
                  or inbox_conversation.participant_two = (select auth.uid())
              )
        )
    );

drop policy if exists "Conversation participants can send messages" on public.messages;
create policy "Conversation participants can send messages"
    on public.messages
    for insert
    to authenticated
    with check (
        sender_id = (select auth.uid())
        and exists (
            select 1
            from public.conversations as inbox_conversation
            where inbox_conversation.id = messages.conversation_id
              and (
                  inbox_conversation.participant_one = (select auth.uid())
                  or inbox_conversation.participant_two = (select auth.uid())
              )
        )
    );

drop policy if exists "Recipients can mark incoming messages as read" on public.messages;
create policy "Recipients can mark incoming messages as read"
    on public.messages
    for update
    to authenticated
    using (
        sender_id <> (select auth.uid())
        and exists (
            select 1
            from public.conversations as inbox_conversation
            where inbox_conversation.id = messages.conversation_id
              and (
                  inbox_conversation.participant_one = (select auth.uid())
                  or inbox_conversation.participant_two = (select auth.uid())
              )
        )
    )
    with check (
        is_read
        and sender_id <> (select auth.uid())
        and exists (
            select 1
            from public.conversations as inbox_conversation
            where inbox_conversation.id = messages.conversation_id
              and (
                  inbox_conversation.participant_one = (select auth.uid())
                  or inbox_conversation.participant_two = (select auth.uid())
              )
        )
    );

create index if not exists messages_conversation_created_at_idx
    on public.messages (conversation_id, created_at);

do $publication$
begin
    if not exists (
        select 1
        from pg_publication
        where pubname = 'supabase_realtime'
    ) then
        raise exception 'Supabase Realtime publication supabase_realtime does not exist.';
    end if;

    if not exists (
        select 1
        from pg_publication_tables
        where pubname = 'supabase_realtime'
          and schemaname = 'public'
          and tablename = 'messages'
    ) then
        alter publication supabase_realtime add table public.messages;
    end if;
end;
$publication$;

create table if not exists public.content_reports (
    id uuid primary key default gen_random_uuid(),
    reporter_id uuid not null references public.profiles (id) on delete cascade,
    target_type text not null check (target_type in ('post', 'comment', 'group', 'project', 'event', 'profile', 'organization')),
    target_id text not null,
    group_id text,
    reason text not null,
    details text not null default '',
    status text not null default 'pending' check (status in ('pending', 'dismissed', 'removed')),
    resolved_by uuid references public.profiles (id) on delete set null,
    resolved_at timestamptz,
    created_at timestamptz not null default now(),
    constraint content_reports_resolution_fields_check check (
        (status = 'pending' and resolved_by is null and resolved_at is null)
        or (status <> 'pending' and resolved_at is not null)
    )
);

alter table public.content_reports
    add column if not exists reporter_id uuid references public.profiles (id) on delete cascade,
    add column if not exists target_type text,
    add column if not exists target_id text,
    add column if not exists group_id text,
    add column if not exists reason text,
    add column if not exists details text not null default '',
    add column if not exists status text not null default 'pending',
    add column if not exists resolved_by uuid references public.profiles (id) on delete set null,
    add column if not exists resolved_at timestamptz,
    add column if not exists created_at timestamptz not null default now();

create index if not exists content_reports_pending_created_at_idx
    on public.content_reports (status, created_at desc);
create index if not exists content_reports_group_status_idx
    on public.content_reports (group_id, status);
create index if not exists content_reports_target_idx
    on public.content_reports (target_type, target_id);

alter table public.content_reports enable row level security;
revoke all on table public.content_reports from anon, authenticated;
grant select, insert on table public.content_reports to authenticated;

create or replace function public.is_content_report_group_moderator(target_group_id text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
    select target_group_id is not null and (
        exists (
            select 1
            from public.groups as managed_group
            where managed_group.id::text = target_group_id
              and managed_group.creator_id = (select auth.uid())
        )
        or exists (
            select 1
            from public.group_members as membership
            where membership.group_id::text = target_group_id
              and membership.user_id = (select auth.uid())
              and membership.status = 'active'
              and lower(membership.role) in ('owner', 'admin', 'moderator')
        )
    );
$function$;

revoke all on function public.is_content_report_group_moderator(text) from public, anon;
grant execute on function public.is_content_report_group_moderator(text) to authenticated;

create or replace function public.is_valid_content_report_group(
    target_type text,
    target_id text,
    target_group_id text
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
    select case
        when target_group_id is null then true
        when target_type = 'group' then exists (
            select 1
            from public.groups as reported_group
            where reported_group.id::text = target_id
              and reported_group.id::text = target_group_id
        )
        when target_type = 'post' then exists (
            select 1
            from public.posts as reported_post
            where reported_post.id::text = target_id
              and reported_post.group_id::text = target_group_id
        )
        when target_type = 'comment' then exists (
            select 1
            from public.post_comments as reported_comment
            join public.posts as parent_post on parent_post.id = reported_comment.post_id
            where reported_comment.id::text = target_id
              and parent_post.group_id::text = target_group_id
        )
        when target_type = 'project' then exists (
            select 1
            from public.projects as reported_project
            where reported_project.id::text = target_id
              and reported_project.group_id::text = target_group_id
        )
        when target_type = 'event' then exists (
            select 1
            from public.events as reported_event
            where reported_event.id::text = target_id
              and reported_event.group_id::text = target_group_id
        )
        else false
    end;
$function$;

revoke all on function public.is_valid_content_report_group(text, text, text) from public, anon;
grant execute on function public.is_valid_content_report_group(text, text, text) to authenticated;

drop policy if exists "Reporters and moderators can read content reports" on public.content_reports;
create policy "Reporters and moderators can read content reports"
    on public.content_reports
    for select
    to authenticated
    using (
        reporter_id = (select auth.uid())
        or exists (
            select 1
            from public.profiles as current_profile
            where current_profile.id = (select auth.uid())
              and current_profile.role = 'admin'
        )
        or public.is_content_report_group_moderator(group_id)
    );

drop policy if exists "Authenticated users can submit content reports" on public.content_reports;
create policy "Authenticated users can submit content reports"
    on public.content_reports
    for insert
    to authenticated
    with check (
        reporter_id = (select auth.uid())
        and status = 'pending'
        and resolved_by is null
        and resolved_at is null
        and public.is_valid_content_report_group(target_type, target_id, group_id)
    );

create or replace function public.resolve_content_report(
    target_report_id uuid,
    target_status text
)
returns void
language plpgsql
security definer
set search_path = ''
as $function$
declare
    selected_report public.content_reports%rowtype;
    current_user_is_admin boolean;
    current_user_manages_group boolean;
begin
    if (select auth.uid()) is null then
        raise exception 'Authentication is required to resolve a content report.';
    end if;

    if target_status not in ('dismissed', 'removed') then
        raise exception 'Unsupported content report resolution: %', target_status;
    end if;

    select *
    into selected_report
    from public.content_reports as report
    where report.id = target_report_id
      and report.status = 'pending'
    for update;

    if not found then
        raise exception 'Pending content report % was not found.', target_report_id;
    end if;

    select exists (
        select 1
        from public.profiles as current_profile
        where current_profile.id = (select auth.uid())
          and current_profile.role = 'admin'
    )
    into current_user_is_admin;

    current_user_manages_group := public.is_content_report_group_moderator(selected_report.group_id);
    if not current_user_is_admin and not current_user_manages_group then
        raise exception 'You are not allowed to resolve this content report.';
    end if;

    if target_status = 'removed' and not current_user_is_admin
       and selected_report.target_type not in ('post', 'comment', 'project', 'event') then
        raise exception 'Group moderators can only remove content belonging to their group.';
    end if;

    update public.content_reports
    set status = target_status,
        resolved_by = (select auth.uid()),
        resolved_at = now()
    where id = selected_report.id;

    if target_status <> 'removed' then
        return;
    end if;

    case selected_report.target_type
        when 'post' then
            delete from public.post_comments as comment
            using public.posts as reported_post
            where comment.post_id = reported_post.id
              and reported_post.id::text = selected_report.target_id
              and (
                  current_user_is_admin
                  or reported_post.group_id::text = selected_report.group_id
              );
            delete from public.posts as post
            where post.id::text = selected_report.target_id
              and (
                  current_user_is_admin
                  or post.group_id::text = selected_report.group_id
              );
        when 'comment' then
            delete from public.post_comments as comment
            where comment.id::text = selected_report.target_id
              and (
                  current_user_is_admin
                  or exists (
                      select 1
                      from public.posts as parent_post
                      where parent_post.id = comment.post_id
                        and parent_post.group_id::text = selected_report.group_id
                  )
              );
        when 'project' then
            delete from public.projects as project
            where project.id::text = selected_report.target_id
              and (
                  current_user_is_admin
                  or project.group_id::text = selected_report.group_id
              );
        when 'event' then
            delete from public.events as event
            where event.id::text = selected_report.target_id
              and (
                  current_user_is_admin
                  or event.group_id::text = selected_report.group_id
              );
        when 'group' then
            if current_user_is_admin then
                delete from public.groups as reported_group
                where reported_group.id::text = selected_report.target_id;
            end if;
        when 'profile' then
            if current_user_is_admin then
                delete from public.profiles as reported_profile
                where reported_profile.id::text = selected_report.target_id;
            end if;
        when 'organization' then
            if current_user_is_admin then
                delete from public.organizations as reported_organization
                where reported_organization.id::text = selected_report.target_id;
            end if;
    end case;
end;
$function$;

revoke all on function public.resolve_content_report(uuid, text) from public, anon;
grant execute on function public.resolve_content_report(uuid, text) to authenticated;

drop policy if exists "Group moderators can read moderated groups" on public.groups;
create policy "Group moderators can read moderated groups"
    on public.groups
    for select
    to authenticated
    using (
        exists (
            select 1
            from public.group_members as membership
            where membership.group_id = groups.id
              and membership.user_id = (select auth.uid())
              and membership.status = 'active'
              and lower(membership.role) = 'moderator'
        )
    );

alter table public.events enable row level security;
alter table public.event_attendees enable row level security;
alter table public.saved_events enable row level security;

grant select on table public.events to anon, authenticated;
grant insert, delete on table public.events to authenticated;
grant select, insert, delete on table public.event_attendees to authenticated;
grant select, insert, delete on table public.saved_events to authenticated;

drop policy if exists "Anyone can view upcoming events" on public.events;
create policy "Anyone can view upcoming events"
    on public.events
    for select
    to anon, authenticated
    using (status = 'upcoming');

drop policy if exists "Authorized users can create events" on public.events;
create policy "Authorized users can create events"
    on public.events
    for insert
    to authenticated
    with check (
        creator_id = (select auth.uid())
        and (
            group_id is null
            or exists (
                select 1
                from public.groups as event_group
                where event_group.id = events.group_id
                  and event_group.creator_id = (select auth.uid())
            )
            or exists (
                select 1
                from public.group_members as membership
                where membership.group_id = events.group_id
                  and membership.user_id = (select auth.uid())
                  and membership.status = 'active'
                  and lower(membership.role) in ('leader', 'admin', 'administrator', 'owner')
            )
        )
        and (
            organization_id is null
            or exists (
                select 1
                from public.organizations as event_organization
                where event_organization.id = events.organization_id
                  and event_organization.creator_id = (select auth.uid())
            )
            or exists (
                select 1
                from public.organization_members as membership
                where membership.organization_id = events.organization_id
                  and membership.user_id = (select auth.uid())
                  and lower(membership.role) in ('leader', 'admin', 'administrator', 'owner')
            )
        )
    );

drop policy if exists "Creators can delete their own events" on public.events;
create policy "Creators can delete their own events"
    on public.events
    for delete
    to authenticated
    using (creator_id = (select auth.uid()));

drop policy if exists "Anyone can view event attendees" on public.event_attendees;
drop policy if exists "Users can view their event attendance" on public.event_attendees;
create policy "Users can view their event attendance"
    on public.event_attendees
    for select
    to authenticated
    using (user_id = (select auth.uid()));

drop policy if exists "Users can join events as themselves" on public.event_attendees;
create policy "Users can join events as themselves"
    on public.event_attendees
    for insert
    to authenticated
    with check (user_id = (select auth.uid()));

drop policy if exists "Users can leave events as themselves" on public.event_attendees;
create policy "Users can leave events as themselves"
    on public.event_attendees
    for delete
    to authenticated
    using (user_id = (select auth.uid()));

drop policy if exists "Users can view their saved events" on public.saved_events;
create policy "Users can view their saved events"
    on public.saved_events
    for select
    to authenticated
    using (user_id = (select auth.uid()));

drop policy if exists "Users can save events for themselves" on public.saved_events;
create policy "Users can save events for themselves"
    on public.saved_events
    for insert
    to authenticated
    with check (user_id = (select auth.uid()));

drop policy if exists "Users can remove their saved events" on public.saved_events;
create policy "Users can remove their saved events"
    on public.saved_events
    for delete
    to authenticated
    using (user_id = (select auth.uid()));

insert into storage.buckets (id, name, public)
values ('user-uploads', 'user-uploads', true)
on conflict (id) do update set public = true;

insert into storage.buckets (id, name, public, file_size_limit)
values ('organization-uploads', 'organization-uploads', true, 5242880)
on conflict (id) do update
set public = true, file_size_limit = 5242880;

drop policy if exists "Users can read files in their own folder" on storage.objects;
create policy "Users can read files in their own folder"
    on storage.objects
    for select
    to authenticated
    using (
        bucket_id = 'user-uploads'
        and (storage.foldername(name))[1] = (select auth.uid()::text)
    );

drop policy if exists "Anyone can read project media" on storage.objects;

drop policy if exists "Users can read profile images" on storage.objects;
create policy "Users can read profile images"
    on storage.objects
    for select
    to authenticated
    using (
        bucket_id = 'user-uploads'
        and name ~ '^[^/]+/(avatar|cover)-[^/]+$'
    );

drop policy if exists "Users can upload files to their own folder" on storage.objects;
create policy "Users can upload files to their own folder"
    on storage.objects
    for insert
    to authenticated
    with check (
        bucket_id = 'user-uploads'
        and (storage.foldername(name))[1] = (select auth.uid()::text)
    );

drop policy if exists "Users can upload organization media to their own folder" on storage.objects;
create policy "Users can upload organization media to their own folder"
    on storage.objects
    for insert
    to authenticated
    with check (
        bucket_id = 'organization-uploads'
        and (storage.foldername(name))[1] = (select auth.uid()::text)
    );

create table if not exists public.notifications (
    id uuid primary key default gen_random_uuid(),
    user_id uuid not null references public.profiles (id) on delete cascade,
    actor_id uuid references public.profiles (id) on delete set null,
    type text not null,
    message text not null,
    link_hash text,
    is_read boolean not null default false,
    created_at timestamptz not null default now()
);

alter table public.notifications
    add column if not exists user_id uuid references public.profiles (id) on delete cascade,
    add column if not exists actor_id uuid references public.profiles (id) on delete set null,
    add column if not exists type text,
    add column if not exists message text,
    add column if not exists link_hash text,
    add column if not exists is_read boolean not null default false,
    add column if not exists created_at timestamptz not null default now();

alter table public.post_likes
    add column if not exists created_at timestamptz not null default now();

create index if not exists notifications_user_created_at_idx
    on public.notifications (user_id, created_at desc);

alter table public.notifications enable row level security;
revoke all on table public.notifications from anon, authenticated;
grant select on table public.notifications to authenticated;
grant update (is_read) on table public.notifications to authenticated;

drop policy if exists "Users can read their own notifications" on public.notifications;
create policy "Users can read their own notifications"
    on public.notifications
    for select
    to authenticated
    using (user_id = (select auth.uid()));

drop policy if exists "Users can mark their own notifications as read" on public.notifications;
create policy "Users can mark their own notifications as read"
    on public.notifications
    for update
    to authenticated
    using (user_id = (select auth.uid()))
    with check (user_id = (select auth.uid()));

drop policy if exists "Users can update files in their own folder" on storage.objects;
create policy "Users can update files in their own folder"
    on storage.objects
    for update
    to authenticated
    using (
        bucket_id = 'user-uploads'
        and (storage.foldername(name))[1] = (select auth.uid()::text)
    )
    with check (
        bucket_id = 'user-uploads'
        and (storage.foldername(name))[1] = (select auth.uid()::text)
    );

drop policy if exists "Users can delete files in their own folder" on storage.objects;
create policy "Users can delete files in their own folder"
    on storage.objects
    for delete
    to authenticated
    using (
        bucket_id = 'user-uploads'
        and (storage.foldername(name))[1] = (select auth.uid()::text)
    );
create or replace function public.emit_activity_notification(
    target_user_id uuid,
    target_actor_id uuid,
    target_type text,
    target_message text,
    target_link_hash text
)
returns void
language plpgsql
security definer
set search_path = ''
as $function$
begin
    if target_user_id is null or target_user_id = target_actor_id then
        return;
    end if;

    insert into public.notifications (user_id, actor_id, type, message, link_hash)
    values (target_user_id, target_actor_id, target_type, target_message, target_link_hash);
end;
$function$;

revoke all on function public.emit_activity_notification(uuid, uuid, text, text, text) from public, anon, authenticated;

create or replace function public.notify_post_like()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
declare
    recipient_id uuid;
    actor_name text;
begin
    select post.author_id into recipient_id
    from public.posts as post
    where post.id = new.post_id;

    select coalesce(nullif(trim(concat_ws(' ', profile.first_name, profile.last_name)), ''), profile.username, 'Someone')
    into actor_name
    from public.profiles as profile
    where profile.id = new.user_id;

    perform public.emit_activity_notification(
        recipient_id,
        new.user_id,
        'like',
        coalesce(actor_name, 'Someone') || ' liked your post.',
        'post:' || new.post_id::text
    );
    return new;
end;
$function$;

create or replace function public.notify_post_comment()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
declare
    recipient_id uuid;
    actor_name text;
begin
    select post.author_id into recipient_id
    from public.posts as post
    where post.id = new.post_id;

    select coalesce(nullif(trim(concat_ws(' ', profile.first_name, profile.last_name)), ''), profile.username, 'Someone')
    into actor_name
    from public.profiles as profile
    where profile.id = new.author_id;

    perform public.emit_activity_notification(
        recipient_id,
        new.author_id,
        'comment',
        coalesce(actor_name, 'Someone') || ' commented on your post.',
        'post:' || new.post_id::text
    );
    return new;
end;
$function$;

create or replace function public.notify_new_follow()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
declare
    actor_name text;
begin
    select coalesce(nullif(trim(concat_ws(' ', profile.first_name, profile.last_name)), ''), profile.username, 'Someone')
    into actor_name
    from public.profiles as profile
    where profile.id = new.follower_id;

    perform public.emit_activity_notification(
        new.following_id,
        new.follower_id,
        'follow',
        coalesce(actor_name, 'Someone') || ' started following you.',
        '#profile'
    );
    return new;
end;
$function$;

create or replace function public.notify_connection_request()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
declare
    actor_name text;
begin
    if new.status <> 'pending' then
        return new;
    end if;

    select coalesce(nullif(trim(concat_ws(' ', profile.first_name, profile.last_name)), ''), profile.username, 'Someone')
    into actor_name
    from public.profiles as profile
    where profile.id = new.requester_id;

    perform public.emit_activity_notification(
        new.addressee_id,
        new.requester_id,
        'connection',
        coalesce(actor_name, 'Someone') || ' sent you a connection request.',
        '#inbox'
    );
    return new;
end;
$function$;

create or replace function public.notify_alliance_request()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
declare
    recipient_id uuid;
    actor_name text;
    target_name text;
begin
    if new.status <> 'pending' then
        return new;
    end if;

    select coalesce(nullif(trim(concat_ws(' ', profile.first_name, profile.last_name)), ''), profile.username, 'Someone')
    into actor_name
    from public.profiles as profile
    where profile.id = new.created_by;

    if new.target_group_id is not null then
        select target_group.name into target_name
        from public.groups as target_group
        where target_group.id = new.target_group_id;
    elsif new.target_organization_id is not null then
        select target_organization.name into target_name
        from public.organizations as target_organization
        where target_organization.id = new.target_organization_id;
    end if;

    for recipient_id in
        select distinct recipients.user_id
        from (
            select target_group.creator_id as user_id
            from public.groups as target_group
            where target_group.id = new.target_group_id
            union
            select membership.user_id
            from public.group_members as membership
            where membership.group_id = new.target_group_id
              and membership.status = 'active'
              and lower(membership.role) in ('owner', 'admin')
            union
            select target_organization.creator_id as user_id
            from public.organizations as target_organization
            where target_organization.id = new.target_organization_id
        ) as recipients
        where recipients.user_id is not null
          and recipients.user_id <> new.created_by
    loop
        perform public.emit_activity_notification(
            recipient_id,
            new.created_by,
            'alliance',
            coalesce(actor_name, 'Someone') || ' sent an alliance request to ' || coalesce(target_name, 'your group') || '.',
            '#groups'
        );
    end loop;

    return new;
end;
$function$;

drop trigger if exists post_likes_notify_post_author on public.post_likes;
create trigger post_likes_notify_post_author
    after insert on public.post_likes
    for each row execute function public.notify_post_like();

drop trigger if exists post_comments_notify_post_author on public.post_comments;
create trigger post_comments_notify_post_author
    after insert on public.post_comments
    for each row execute function public.notify_post_comment();

drop trigger if exists follows_notify_followed_user on public.follows;
create trigger follows_notify_followed_user
    after insert on public.follows
    for each row execute function public.notify_new_follow();

drop trigger if exists connections_notify_addressee on public.connections;
create trigger connections_notify_addressee
    after insert on public.connections
    for each row execute function public.notify_connection_request();

drop trigger if exists group_alliances_notify_target on public.group_alliances;
create trigger group_alliances_notify_target
    after insert on public.group_alliances
    for each row execute function public.notify_alliance_request();

revoke all on function public.notify_post_like() from public, anon, authenticated;
revoke all on function public.notify_post_comment() from public, anon, authenticated;
revoke all on function public.notify_new_follow() from public, anon, authenticated;
revoke all on function public.notify_connection_request() from public, anon, authenticated;
revoke all on function public.notify_alliance_request() from public, anon, authenticated;

do $publication$
begin
    if not exists (
        select 1
        from pg_publication
        where pubname = 'supabase_realtime'
    ) then
        raise exception 'Supabase Realtime publication supabase_realtime does not exist.';
    end if;

    if not exists (
        select 1
        from pg_publication_tables
        where pubname = 'supabase_realtime'
          and schemaname = 'public'
          and tablename = 'notifications'
    ) then
        alter publication supabase_realtime add table public.notifications;
    end if;
end;
$publication$;

-- Function to get active member counts per group (SECURITY DEFINER, works for anon + authenticated)
create or replace function public.get_group_member_counts()
returns table (group_id uuid, member_count integer)
language sql
security definer
set search_path = ''
as $function$
    select g.id as group_id,
           count(*)::integer as member_count
    from public.group_members m
    join public.groups g on m.group_id = g.id
    where m.status = 'active'
      and g.privacy = 'public'
      and g.is_hidden = false
    group by g.id;
$function$;

revoke all on function public.get_group_member_counts() from public, anon, authenticated;
grant execute on function public.get_group_member_counts() to anon, authenticated;

