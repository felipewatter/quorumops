# Histórico de versões

## [1.0.2] - 2026-12-03

- Atualiza a documentação de publicação e o texto de ajuda da CLI.
- Sincroniza a versão do manifesto, lockfile e CLI; sem alteração funcional.

## [1.0.1] - 2026-11-30

- Atualiza actions/checkout e actions/setup-node após aprovação da matriz Node 22/24.
- Mantém a versão do manifesto, lockfile e CLI sincronizada; publicação condicionada ao CI e ao SHA atual da main.


## [1.0.0] - 2026-11-09 (candidato local; release remoto pendente)

- Primeira implementação do gate local com planos efêmeros e vinculação de política por SHA-256.
- Assinaturas Ed25519 de aprovações com identidades e chaves públicas distintas.
- Quórum de no mínimo dois aprovadores e impedimento de autoaprovação.
- Runbooks de checagem de arquivo, asserção JSON, registro de marcador e comandos predefinidos por política.
- Simulação padrão; execução requer `--commit` e diretório de estado privado.
- Controle de replay mediante reclamação atômica do identificador do plano.
- Receipt com resumo das etapas, SHA-256 local e inspeção posterior.
- Testes unitários/de segurança, smoke E2E, CI matricial e release automático somente após CI aprovado na branch main.
