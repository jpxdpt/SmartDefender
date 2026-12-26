# Política de regras versionada — laboratório

O formato legado `DEFENDER_RULE_VERIFY_KEY` continua a validar o ficheiro YAML exato com assinatura Ed25519 destacada `.sig`, sem controlo de versão. O perfil versionado é opt-in e independente. Requer a feature journal.

## Provisionamento offline
O administrador controla o diretório de configuração, o estado SQLite e a chave pública por permissões do SO. O assinante mantém a chave privada fora do endpoint. Não distribuir a chave privada, não usar chaves de testes. Cada organização/âmbito deve ter estado e escopo próprios. A sequência é um inteiro positivo crescente até i64::MAX; cada manifesto é único para a sequência. A assinatura é dos bytes exatos do manifesto JSON, com prefixo ASCII `defender-signed-policy-v1` e byte NUL, Ed25519, codificada em hexadecimal (64 bytes). Chave pública hexadecimal de 32 bytes. O ficheiro YAML exacto tem SHA-256 minúsculo de 64 caracteres. O manifesto `rules.yaml.policy.json` contém apenas `schema_version: 1`, `scope` (1..128 caracteres ASCII alfanuméricos, ponto, traço ou underscore), `sequence` e `rules_sha256`. Assinatura em `rules.yaml.policy.json.sig`; manifesto <=4096 bytes.

Com um bundle validado e estado novo (o caminho **não pode existir**):
```text
defender-detector init-signed-policy policy.db escola-lab rules.yaml public.hex
defender-detector verify-signed-policy policy.db escola-lab rules.yaml public.hex
```
A partir daqui, configurar `DEFENDER_POLICY_STATE` com o caminho protegido de policy.db, `DEFENDER_POLICY_SCOPE=escola-lab` e `DEFENDER_RULE_VERIFY_KEY` com a chave pública fornecida separadamente. A configuração parcial falha de forma fechada. Sem essas duas variáveis de política, o modo legado mantém-se. O modo demo nativo recusa qualquer variável de assinatura/política externa.

Para aceitar uma atualização com uma sequência superior, após revisão humana e distribuição local do bundle:
```text
defender-detector accept-signed-policy policy.db escola-lab rules.yaml public.hex
defender-detector verify-signed-policy policy.db escola-lab rules.yaml public.hex
```
Aceitação verifica chave, âmbito, sintaxe/regras, assinatura e digest antes de uma transação SQLite imediata. Uma sequência igual só é idempotente para o mesmo manifesto exato; inferior é recusada. O carregamento verifica exclusivamente a versão aceite, com SQLite read-only. Não altera um journal existente; a proteção de fingerprint do journal exige novo journal quando as regras mudam. Reiniciar o processo de deteção/collector para carregar a nova versão; processos já ativos mantêm as regras carregadas até reinício. Não há distribuição automática, rotação de chave nem alteração de resposta. Se o estado desaparecer, a verificação e aceitação recusam; não inicializar de novo só para contornar um erro. A inicialização inicial é uma operação explícita e privilegiada, pode aceitar um manifesto antigo se o operador escolher um desatualizado. Se falhar após criar o ficheiro, manter para diagnóstico e reavaliar o provisionamento.

## Modelo de ameaça
Protege contra replay/downgrade de bundles válidos com acesso apenas aos ficheiros de política, enquanto a chave pública, scope e base local permanecem protegidos. A assinatura do manifesto anterior permite detetar alterações simples de sequência/manifesto; não garante resistência a alguém que substitua integralmente a base por uma cópia antiga válida, consiga modificar configuração ou comprometa o assinante. Uma âncora de versão externa confiável e plano de rotação de chave são requisitos futuros para esse cenário. Não classificar como mecanismo inviolável. A validação foi desenvolvida em cloud Linux, não executada em Windows nativo.
