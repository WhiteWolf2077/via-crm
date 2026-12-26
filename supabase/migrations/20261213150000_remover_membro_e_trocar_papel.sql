-- Remover um Membro e trocar o Papel passam a rodar no servidor (issue #29).
-- Antes, a tela fazia UPDATE e DELETE direto nas tabelas. As políticas de user_roles só deixam o
-- Proprietário mexer, e a de profiles só deixa cada um mudar o próprio perfil. Para um Administrador
-- (e, no caso do perfil, até para o Proprietário) o banco filtrava a linha em silêncio, o PostgREST
-- não devolvia erro, e a tela mostrava "Membro removido" ou "Papel atualizado" sem nada ter mudado.
-- Agora as duas ações passam por funções SECURITY DEFINER que conferem quem está chamando e
-- devolvem um erro claro quando não pode.
--
-- Regras, nas duas funções:
-- * só Proprietário ou Administrador, e só dentro da própria Organização;
-- * ninguém age sobre si mesmo;
-- * só o Proprietário mexe em outro Proprietário, e só ele dá o Papel de Proprietário;
-- * a Organização nunca fica sem Proprietário.

CREATE OR REPLACE FUNCTION public.set_member_role(p_user_id uuid, p_role public.app_role)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public'
AS $$
DECLARE
  v_caller uuid := auth.uid();
  v_org uuid;
  v_caller_role public.app_role;
  v_target_role public.app_role;
BEGIN
  IF v_caller IS NULL THEN
    RAISE EXCEPTION 'É preciso estar logado.';
  END IF;
  IF p_user_id = v_caller THEN
    RAISE EXCEPTION 'Você não pode alterar seu próprio Papel.';
  END IF;

  SELECT org_id INTO v_org FROM public.profiles WHERE id = v_caller;
  IF v_org IS NOT NULL THEN
    SELECT role INTO v_caller_role FROM public.user_roles WHERE user_id = v_caller AND org_id = v_org;
  END IF;
  IF v_caller_role IS NULL OR v_caller_role NOT IN ('owner', 'admin') THEN
    RAISE EXCEPTION 'Só o Proprietário ou um Administrador pode alterar Papéis.';
  END IF;

  SELECT role INTO v_target_role FROM public.user_roles WHERE user_id = p_user_id AND org_id = v_org;
  IF v_target_role IS NULL THEN
    RAISE EXCEPTION 'Esta pessoa não é Membro da sua Organização.';
  END IF;
  IF v_caller_role <> 'owner' AND (v_target_role = 'owner' OR p_role = 'owner') THEN
    RAISE EXCEPTION 'Só o Proprietário pode dar ou tirar o Papel de Proprietário.';
  END IF;
  IF v_target_role = 'owner' AND p_role <> 'owner'
     AND (SELECT count(*) FROM public.user_roles WHERE org_id = v_org AND role = 'owner') <= 1 THEN
    RAISE EXCEPTION 'A Organização precisa de pelo menos um Proprietário.';
  END IF;

  UPDATE public.user_roles SET role = p_role WHERE user_id = p_user_id AND org_id = v_org;
END;
$$;

CREATE OR REPLACE FUNCTION public.remove_member(p_user_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public'
AS $$
DECLARE
  v_caller uuid := auth.uid();
  v_org uuid;
  v_caller_role public.app_role;
  v_target_role public.app_role;
BEGIN
  IF v_caller IS NULL THEN
    RAISE EXCEPTION 'É preciso estar logado.';
  END IF;
  IF p_user_id = v_caller THEN
    RAISE EXCEPTION 'Você não pode remover a si mesmo.';
  END IF;

  SELECT org_id INTO v_org FROM public.profiles WHERE id = v_caller;
  IF v_org IS NOT NULL THEN
    SELECT role INTO v_caller_role FROM public.user_roles WHERE user_id = v_caller AND org_id = v_org;
  END IF;
  IF v_caller_role IS NULL OR v_caller_role NOT IN ('owner', 'admin') THEN
    RAISE EXCEPTION 'Só o Proprietário ou um Administrador pode remover Membros.';
  END IF;

  SELECT role INTO v_target_role FROM public.user_roles WHERE user_id = p_user_id AND org_id = v_org;
  IF v_target_role IS NULL THEN
    RAISE EXCEPTION 'Esta pessoa não é Membro da sua Organização.';
  END IF;
  IF v_target_role = 'owner' THEN
    IF v_caller_role <> 'owner' THEN
      RAISE EXCEPTION 'Só o Proprietário pode remover outro Proprietário.';
    END IF;
    IF (SELECT count(*) FROM public.user_roles WHERE org_id = v_org AND role = 'owner') <= 1 THEN
      RAISE EXCEPTION 'A Organização precisa de pelo menos um Proprietário.';
    END IF;
  END IF;

  -- Sai das Equipes da Organização, perde o Papel e deixa de pertencer à Organização.
  -- É o org_id do perfil que as políticas usam (user_belongs_to_org): sem ele, o acesso acaba.
  DELETE FROM public.team_members tm
  USING public.teams t
  WHERE tm.team_id = t.id AND t.org_id = v_org AND tm.user_id = p_user_id;

  DELETE FROM public.user_roles WHERE user_id = p_user_id AND org_id = v_org;

  UPDATE public.profiles SET org_id = NULL WHERE id = p_user_id AND org_id = v_org;
END;
$$;

-- Só quem está logado chama as funções; a permissão de verdade é conferida dentro delas.
REVOKE EXECUTE ON FUNCTION public.set_member_role(uuid, public.app_role) FROM PUBLIC, anon;
REVOKE EXECUTE ON FUNCTION public.remove_member(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.set_member_role(uuid, public.app_role) TO authenticated;
GRANT EXECUTE ON FUNCTION public.remove_member(uuid) TO authenticated;

-- O org_id do perfil é o que dá acesso, então só o servidor pode mudar essa coluna. A política deixa
-- cada um editar o próprio perfil, e sem isto a pessoa removida gravava o org_id de volta e entrava de novo.
REVOKE INSERT, UPDATE ON public.profiles FROM anon, authenticated;
GRANT UPDATE (name, title, timezone, avatar_url, onboarding_completed, onboarding_step)
  ON public.profiles TO authenticated;

-- Quem foi removido fica com org_id NULL, e a política de leitura mostrava esses perfis (nome e e-mail)
-- até para quem não está logado.
ALTER POLICY "Users can view profiles in own org" ON public.profiles TO authenticated;

-- Nenhuma tela chama estas duas funções de criação da Organização, então elas ficam só para o servidor.
REVOKE EXECUTE ON FUNCTION public.initialize_org_owner(uuid, uuid) FROM PUBLIC, anon, authenticated;
REVOKE EXECUTE ON FUNCTION public.create_organization_for_user(uuid, text, text, jsonb) FROM PUBLIC, anon, authenticated;
