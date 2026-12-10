-- PASO 2 de 2 — Correr DESPUÉS de publicar la app nueva y probar que el login funciona.
-- Desde acá, sin usuario y contraseña no se puede leer ni tocar nada.

-- Borra todas las reglas viejas (por ejemplo "acceso anonimo") y deja solo las rc_.
do $$
declare p record;
begin
  for p in
    select policyname, tablename from pg_policies
    where schemaname = 'public'
      and tablename in ('rendiciones', 'gastos', 'usuarios')
      and policyname not like 'rc\_%'
  loop
    execute format('drop policy %I on public.%I', p.policyname, p.tablename);
  end loop;
end $$;

-- La tabla de usuarios (con las contraseñas) queda inaccesible desde el navegador.
-- Solo la lee el worker, con la clave secreta. Se sigue administrando desde el panel de Supabase.
alter table public.usuarios enable row level security;
revoke all on public.usuarios from anon, authenticated;

-- Control: solo tienen que quedar reglas rc_.
select tablename, policyname, cmd, roles from pg_policies
where schemaname = 'public' order by tablename, policyname;
