-- PASO 1 de 2 — Se puede correr con la app vieja funcionando: no le saca acceso a nada.
-- Supabase → SQL Editor → pegar todo → Run.
--
-- Los usuarios siguen siendo los de la tabla "usuarios". El worker crea solo, al primer
-- login de cada uno, una cuenta espejo <usuario>@rendicion.local en Supabase Auth.

-- Rol del usuario logueado, leído de la tabla "usuarios" (null si no está logueado).
-- Mismo criterio que usaba la app: readonly > admin > cajera.
create or replace function public.mi_rol() returns text
language sql stable security definer set search_path = public
as $$
  select case
           when trim(coalesce(u.rol, '')) = 'readonly' then 'readonly'
           when trim(coalesce(u.rol, '')) = 'admin' or u.admin then 'admin'
           else 'cajera'
         end
  from public.usuarios u
  join auth.users a on lower(a.email) = lower(u.usuario) || '@rendicion.local'
  where a.id = auth.uid()
$$;
revoke execute on function public.mi_rol() from public, anon;
grant execute on function public.mi_rol() to authenticated;

-- Las cajeras no pueden leer rendiciones; solo preguntar si ya existe una para una fecha.
create or replace function public.existe_rendicion(p_fecha text) returns boolean
language sql stable security definer set search_path = public
as $$ select exists (select 1 from public.rendiciones where fecha = p_fecha) $$;
revoke execute on function public.existe_rendicion(text) from public, anon;
grant execute on function public.existe_rendicion(text) to authenticated;

-- Reglas nuevas (prefijo rc_). Todas exigen estar logueado.
alter table public.rendiciones enable row level security;
drop policy if exists rc_rend_leer   on public.rendiciones;
drop policy if exists rc_rend_cargar on public.rendiciones;
drop policy if exists rc_rend_editar on public.rendiciones;
drop policy if exists rc_rend_borrar on public.rendiciones;
create policy rc_rend_leer   on public.rendiciones for select to authenticated using (public.mi_rol() in ('admin', 'readonly'));
create policy rc_rend_cargar on public.rendiciones for insert to authenticated with check (public.mi_rol() in ('admin', 'cajera'));
create policy rc_rend_editar on public.rendiciones for update to authenticated using (public.mi_rol() = 'admin') with check (public.mi_rol() = 'admin');
create policy rc_rend_borrar on public.rendiciones for delete to authenticated using (public.mi_rol() = 'admin');

alter table public.gastos enable row level security;
drop policy if exists rc_gastos_leer     on public.gastos;
drop policy if exists rc_gastos_escribir on public.gastos;
create policy rc_gastos_leer     on public.gastos for select to authenticated using (public.mi_rol() in ('admin', 'readonly'));
create policy rc_gastos_escribir on public.gastos for all    to authenticated using (public.mi_rol() = 'admin') with check (public.mi_rol() = 'admin');
