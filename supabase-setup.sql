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

alter table public.organizations enable row level security;
alter table public.groups enable row level security;
alter table public.group_members enable row level security;
alter table public.group_members
    add column if not exists title text;

grant select on table public.organizations, public.groups to anon, authenticated;
grant update (verification_status) on table public.organizations to authenticated;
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
          and membership.role in ('owner', 'admin')
    );
$function$;

revoke all on function public.is_group_admin(uuid) from public, anon;
grant execute on function public.is_group_admin(uuid) to authenticated;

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
    using (privacy = 'public' and is_hidden = false);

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
        and role = 'member'
        and exists (
            select 1
            from public.groups as discover_group
            where discover_group.id = group_members.group_id
              and discover_group.privacy = 'public'
              and discover_group.is_hidden = false
        )
    );

drop policy if exists "Users can leave their own groups" on public.group_members;
create policy "Users can leave their own groups"
    on public.group_members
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

create table if not exists public.connections (
    id uuid primary key default gen_random_uuid(),
    requester_id uuid not null references public.profiles (id) on delete cascade,
    addressee_id uuid not null references public.profiles (id) on delete cascade,
    status text not null default 'pending'
        check (status in ('pending', 'accepted', 'rejected')),
    created_at timestamptz not null default now(),
    constraint connections_cannot_connect_self check (requester_id <> addressee_id)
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
values ('user-uploads', 'user-uploads', false)
on conflict (id) do update set public = false;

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
