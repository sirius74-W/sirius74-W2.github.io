-- こよみ帳 2 / 旧 setup.sql を適用済みのプロジェクトで実行
-- 既存の勤務・収入・支出・勤務パターンはそのまま利用します。
begin;

create table if not exists koyomi_private.plans (
 owner_id uuid not null references auth.users(id) on delete cascade,
 plan_key text not null check (plan_key ~ '^(pay|goal|budget:[1-9][0-9]{3}-(0[1-9]|1[0-2])|fixed:[0-9a-f]{32})$'),
 revision integer not null default 1 check (revision>0),
 payload jsonb check (payload is null or (jsonb_typeof(payload)='object' and octet_length(payload::text)<=65536)),
 primary key (owner_id,plan_key)
);
alter table koyomi_private.plans enable row level security;
revoke all on table koyomi_private.plans from public,anon,authenticated;
grant select,insert,update on table koyomi_private.plans to authenticated;
drop policy if exists koyomi_plan_owner on koyomi_private.plans;
create policy koyomi_plan_owner on koyomi_private.plans
 for all to authenticated
 using (owner_id=(select auth.uid()))
 with check (owner_id=(select auth.uid()));

-- 既存の関数と別の名前を使い、旧版の読み込みにも対応します。
create or replace function public.koyomi_read_v2(p_owner uuid)
returns jsonb language sql stable security invoker set search_path='' as $$
 select public.koyomi_read(p_owner) ||
  coalesce((select jsonb_agg(jsonb_build_object('kind','plan','key',plan_key,'rev',revision,'value',payload))
            from koyomi_private.plans
            where owner_id=(select auth.uid()) and owner_id=p_owner),'[]'::jsonb);
$$;

create or replace function public.koyomi_plan_write(
 p_owner uuid, p_key text, p_expected integer, p_value jsonb
) returns integer language plpgsql security invoker set search_path='' as $$
declare next_rev integer;
begin
 if auth.uid() is null or auth.uid() is distinct from p_owner then
  raise exception 'account_changed' using errcode='42501';
 end if;
 if p_expected is null then
  insert into koyomi_private.plans(owner_id,plan_key,payload)
   values (p_owner,p_key,nullif(p_value,'null'::jsonb))
   on conflict do nothing returning revision into next_rev;
 else
  update koyomi_private.plans set revision=revision+1,payload=nullif(p_value,'null'::jsonb)
   where owner_id=p_owner and plan_key=p_key and revision=p_expected returning revision into next_rev;
 end if;
 return next_rev;
end;
$$;

create or replace function public.koyomi_import_v2(p_owner uuid,p_items jsonb)
returns integer language plpgsql security invoker set search_path='' as $$
declare
 plans_added integer;
 prior_items jsonb;
begin
 if auth.uid() is null or auth.uid() is distinct from p_owner then
  raise exception 'account_changed' using errcode='42501';
 end if;
 insert into koyomi_private.plans(owner_id,plan_key,payload)
  select p_owner,x.key,x.value from jsonb_to_recordset(p_items) as x(kind text,key text,value jsonb)
   where x.kind='plan' and x.value is not null
   on conflict do nothing;
 get diagnostics plans_added = row_count;
 select coalesce(jsonb_agg(item),'[]'::jsonb) into prior_items
  from jsonb_array_elements(p_items) as x(item) where item->>'kind' in ('record','preset');
 return plans_added + public.koyomi_import(p_owner,prior_items);
end;
$$;

-- 一括登録は1回のトランザクションで保存。同じアカウントの同時一括登録を直列化します。
create or replace function public.koyomi_batch(p_owner uuid,p_items jsonb)
returns integer language plpgsql security invoker set search_path='' as $$
declare pending jsonb;
begin
 if auth.uid() is null or auth.uid() is distinct from p_owner then
  raise exception 'account_changed' using errcode='42501';
 end if;
 perform pg_advisory_xact_lock(hashtextextended(p_owner::text,0));
 select coalesce(jsonb_agg(q.item),'[]'::jsonb) into pending from (
  select distinct on (item->'value'->>'date',item->'value'->>'start',item->'value'->>'end') item
  from jsonb_array_elements(p_items) as x(item)
  where item->>'kind'='record' and item->'value'->>'type'='shift'
   and not exists (
    select 1 from koyomi_private.items stored
     where stored.owner_id=p_owner and stored.kind='record' and stored.payload->>'type'='shift'
      and stored.payload->>'date'=item->'value'->>'date'
      and stored.payload->>'start'=item->'value'->>'start'
      and stored.payload->>'end'=item->'value'->>'end'
   )
 ) q;
 return public.koyomi_import(p_owner,pending);
end;
$$;

revoke all on function public.koyomi_read_v2(uuid), public.koyomi_plan_write(uuid,text,integer,jsonb),
 public.koyomi_import_v2(uuid,jsonb),public.koyomi_batch(uuid,jsonb) from public,anon;
grant execute on function public.koyomi_read_v2(uuid),public.koyomi_plan_write(uuid,text,integer,jsonb),
 public.koyomi_import_v2(uuid,jsonb),public.koyomi_batch(uuid,jsonb) to authenticated;

-- 既存のユーザーがいる場合、設定の読み書き・所有者分離・重複登録を一時データで確認。
do $$
begin
 perform set_config('koyomi_check.owner',coalesce((select id::text from auth.users order by created_at limit 1),''),true);
 if has_table_privilege('anon','koyomi_private.plans','select')
   or has_function_privilege('anon','public.koyomi_read_v2(uuid)','execute')
   or has_function_privilege('anon','public.koyomi_plan_write(uuid,text,integer,jsonb)','execute')
   or has_function_privilege('anon','public.koyomi_import_v2(uuid,jsonb)','execute')
   or has_function_privilege('anon','public.koyomi_batch(uuid,jsonb)','execute') then
  raise exception 'Unexpected anonymous access';
 end if;
end;
$$;
savepoint koyomi_test;
set local role authenticated;
do $$
declare
 a uuid := nullif(current_setting('koyomi_check.owner'),'')::uuid;
 b uuid := gen_random_uuid();
 k text := replace(gen_random_uuid()::text,'-','');
 plan_id text := 'fixed:' || k;
 entries jsonb;
 n integer;
begin
 if a is null then return; end if;
 perform set_config('request.jwt.claim.sub',a::text,true);
 perform set_config('request.jwt.claims',jsonb_build_object('sub',a,'role','authenticated')::text,true);
 if public.koyomi_plan_write(a,plan_id,null,'{"test":true}'::jsonb) is distinct from 1 then
  raise exception 'Plan test failed';
 end if;
 if public.koyomi_plan_write(a,plan_id,2,null) is not null then raise exception 'Revision test failed'; end if;
 if not (public.koyomi_read_v2(a) @> jsonb_build_array(jsonb_build_object('kind','plan','key',plan_id))) then
  raise exception 'Missing plan';
 end if;
 entries:=jsonb_build_array(jsonb_build_object('kind','record','key',k,'value',
  jsonb_build_object('id',k,'date','1000-01-01','type','shift','start','03:27','end','03:28','rate',100,'name','test')));
 n:=public.koyomi_batch(a,entries);
 if n not in (0,1) or public.koyomi_batch(a,entries) <> 0 then raise exception 'Batch test failed'; end if;
 if public.koyomi_import_v2(a,entries)<>0 and n=1 then raise exception 'Import test failed'; end if;
 perform set_config('request.jwt.claim.sub',b::text,true);
 perform set_config('request.jwt.claims',jsonb_build_object('sub',b,'role','authenticated')::text,true);
 if public.koyomi_read_v2(a)<>'[]'::jsonb or exists(select 1 from koyomi_private.plans where owner_id=a) then
  raise exception 'Owner test failed';
 end if;
 begin
  perform public.koyomi_plan_write(a,plan_id,1,null);
  raise exception 'Owner write test failed';
 exception when insufficient_privilege then null;
 end;
end;
$$;
rollback to savepoint koyomi_test;
release savepoint koyomi_test;
notify pgrst,'reload schema';
commit;
select 'OK - Koyomi 2' as result;

