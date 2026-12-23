# Newt: envelope protegido e claim durável (em desenvolvimento)

## Estado nesta branch

- `proto.SealNewtSecret` cifra bytes somente para a chave X25519 do agente, usando chave efêmera e AES-256-GCM. Empresa/vínculo deve ser validado fora dessa função, e operação, Site, dispositivo, agente e expiração entram na autenticação do envelope.
- `proto.OpenNewtSecret` é uma primitiva isolada: o chamador deve efetuar antes o claim persistido de uso único, vincular chave pública ao agente autenticado e apagar o plaintext imediatamente após a operação.
- `store.ReserveNewtClaim` cria o registro sem credencial, `ClaimNewtDelivery` consome atomicamente o grant antes do envio e `FinalizeNewtClaim` aceita apenas um claim anterior. Não permitir retry automático após timeout, crash ou status incerto.
- Agente deixa de registrar `cmd.Args` nos logs de comandos assinados. A capacidade `newt.enroll.v1` está somente reservada e **não anunciada**.
- A atestação Newt informa apenas identidade/serviço. TLS pinado e assinatura de comandos preexistentes permanecem obrigatórios.

## Pendências bloqueantes para habilitar produção

1. Gerar e preservar a chave X25519 do agente em armazenamento privado/ACL Windows, com publicação autenticada, rotação e vínculo transacional a dispositivo+identidade de agente. Não confiar em chave recebida diretamente do browser.
2. Implementar troca de envelopes entre Portal, servidor RMM e agente sem passar pelo `device_tasks.args`, script library, logs, ferramentas de observabilidade ou argumentos de processo; usar transporte nativo dedicado e limitado.
3. Proteger contra replay após restart também no agente Windows, registrando de forma durável o identificador consumido **antes** de abrir a cifra e executar qualquer instalação.
4. Homologar interface do Pangolin CLI que não exponha segredo em command line; enquanto não houver interface apropriada, manter a instalação do serviço somente como procedimento supervisionado.
5. Confirmar o processo Windows instalado, em execução, auto-start e conexão observada do Site no Pangolin; não confundir job RMM bem sucedido com instalação do Newt.
6. Provar autorização por empresa, dispositivo, agente, Site e técnico em toda transição; testar crash, expiração, revogação, duas solicitações concorrentes e logs/telemetria.
7. Revisar a política de retenção dos claims, invalidar grants após revogação de dispositivo e testar migração SQL com banco real.

**Não habilitar endpoint de credenciais, worker de inscrição ou anúncio de capability até os itens acima estarem completos.**


## Agent — chave privada e replay durável (23/12/2026)

- `agent.LoadOrCreateNewtRecipientKey` cria/recupera chave X25519 separada da identidade TLS, sob o diretório protegido do agente, com arquivo exclusivo, `Sync`, validação da confiança do caminho e falha fechada em caso de corrupção. Não recria automaticamente chave inválida, pois isso quebraria o vínculo com o servidor.
- `agent.ClaimNewtOperation` grava marcador exclusivo baseado no identificador da operação antes de qualquer uso do envelope, rejeita operação repetida, escopo inválido, expirado, diretório não confiável e evita reutilização depois do restart. A marcação de consumo continua permanente até haver política explícita de retenção e limpeza.
- Testes novos: chave preservada em leituras sucessivas, corrupção sem rotação automática, claim único, alteração de Site/dispositivo mantendo o mesmo operationId, expiração, tentativa de reutilização após reabertura.
- **Limites ainda existentes:** as chaves ainda não são publicadas de forma autenticada e versionada ao servidor; o claim não está ligado a um comando Newt ativo nem à prova de empresa/dispositivo; não há API segura do instalador Windows nem integração do comando assinada. Ainda é preciso homologar durabilidade de diretório/queda de energia e proteção da chave no Windows com DPAPI/ACL e processo de rotação/revogação.
- O recurso não está habilitado e não anuncia `newt.enroll.v1`. Nada instala serviços remotamente nem recebe segredos reais nesta branch.


## Identidade X25519 anunciada em canal mTLS — 23/12/2026

- Migration `027_newt_recipient_keys.sql` guarda apenas chave **pública**, hash, identidade de agente, dispositivo e timestamps. Não mantém segredo Newt nem chave privada.
- `agent.client.session` carrega/cria a chave X25519 local e envia somente sua chave pública opcional em `proto.Hello`. Agentes antigos seguem compatíveis; o recurso `newt.enroll.v1` continua **desabilitado**.
- `web.agentMessage` registra a chave somente depois de `DeviceByKey` confirmar a identidade TLS cliente; IDs de dispositivo/agente vêm do servidor, não de parâmetros enviados pelo agente.
- `store.RegisterNewtRecipientKey` aceita primeira inscrição ou confirmação da mesma chave para a identidade inscrita. Qualquer rotação implícita, revogação ou divergência é recusada; `NewtRecipientPublicKey` lê somente a chave da identidade atual e não disponibiliza endpoint público.
- **Pendente de homologação:** testes reais de migração PostgreSQL, colisão/concorrência de registros, chave trocada, ausência de conexão e re-inscrição, além de compilação Go. Este ambiente não dispõe de checkout local com rede para executar gofmt/go test; nenhum resultado CI foi tratado como aprovação.
- **Atenção:** anúncio de chave autenticada não equivale a autorização de enrolamento. Faltam ainda a execução nativa, consumo ligado ao comando assinado, autorização organizacional, atestação independente e uma interface Pangolin que não exponha `--secret` na lista de processos Windows.


## Hardening do handshake e claims (continuação)

- Corrigido o arquivo Go do marcador local de consumo por operação, preservando unicidade do `operationId` mesmo sob outro dispositivo/Site.
- Falha ao registrar a chave pública Newt não interrompe mais o handshake/monitoramento RMM normal: apenas o provisionamento Newt permanece indisponível. Não registrar chave ou erro de banco com detalhes sensíveis em logs.
- A reserva do grant consulta de forma atômica a chave X25519 autenticada do dispositivo e o vínculo de identidade atual, exigindo que a chave não esteja revogada. Não aceitar `recipient_key_hash` arbitrário.
- O consumo do grant revalida o vínculo com dispositivo/agente e o estado de revogação da chave. Revogação ou reinscrição após a reserva bloqueiam entrega.
- Pendente essencial: migrar e testar as tabelas `026`/`027`, validar concorrência de claim, preparar rotação explícita, acoplar autorização de empresa/Site à execução e provar instalação do serviço sem segredo em argumentos. Não habilitar `newt.enroll.v1`.
- Checklist de regressão: handshake com chave ausente/corrompida, DB da integração indisponível, migração ainda não aplicada, troca de chave, re-enrollment, revogação entre reserva/claim, dupla execução, refresh de agente e desconexão durante o job.


## RMM01 / RMM02 — contrato de comando e configuração protegida (23/12/2026)

**Verificação externa:** a documentação oficial `https://docs.pangolin.net/manage/sites/install-newt` confirma que o Newt no Windows lê `%PROGRAMDATA%\\newt\\newt-client\\config.json` e pode usar `newt.exe install` / `newt.exe start` sem credenciais em argumentos. Isso se refere ao **Newt independente**: não equiparar automaticamente ao MSI do Pangolin CLI instalado pelo pacote atual RMMZit.

- `proto.NewtEnrollCommand` define args de uma futura operação **assinada**: escopo, envelope, ID Newt e endpoint HTTPS. A validação recusa identidade incorreta, prazo expirado, endpoint com usuário/credenciais, ID malformado e envelope não reconhecido.
- `agent.PrepareNewtEnrollment` fornece o limite nativo de execução: valida destinatário e operação, efetua claim local durável, abre a cifra somente na memória do agente, chama um adaptador restrito e exige prova sem segredo de serviço Windows em execução/auto-start. Em falha, não repete a operação nem relata sucesso. Ele **não foi registrado** em `handlers` nem ligado a `Server.call`.
- `agent.StageNewtServiceConfig` (somente Windows) prepara, sem sobrescrever, o arquivo JSON oficial no diretório `%PROGRAMDATA%\\newt\\newt-client`, com ACLs restritas via `ProtectDir`, rejeição de caminhos não confiáveis, escrita exclusiva e `Sync`. Não inicia o Newt, não aceita segredo vindo de script e não está invocado por um handler.
- Foram adicionados testes de comando inválido, destinatário, replay e tentativa de usar envelope adulterado; **escritos, não executados**.
- A alteração em `dirtrust_other.go` mantém a checagem dos arquivos Newt em builds não Windows.
- **Ainda bloqueado para uso real:** contrato de pacote/binário Newt independente aprovado e conferido por hash, serviço nativo Windows identificado e verificado pelo SCM, interface entre Portal (empresa/Site) e RMM (identidade do dispositivo), envio transiente pelo comando assinado sem persistir `device_tasks.args`, atestação autenticada e conciliação de operações incertas.
- **Não registrar a capacidade** `newt.enroll.v1`, não criar botão remoto operacional nem realizar instalações em clientes até a homologação do binário e do serviço Windows. O caminho supervisionado Pangolin CLI/PowerShell no Portal continua disponível.

Gate antes do merge: `gofmt -w` nos arquivos alterados, `go test ./internal/proto ./internal/agent ./internal/store`, migrações 026/027 em PostgreSQL isolado, testes de Windows SCM, ACL, symlink, reinício e concorrência, revisão da matriz de autorização e ausência de segredos nos logs. Nenhuma dessas validações foi executada nesta sessão.

## Diretriz operacional — agente RMMZit como instalador oficial

O **instalador/orquestrador oficial da Trilink** para o Newt é o agente RMMZit já implantado no Windows. Não criar um segundo agente, executor paralelo ou instalador independente no Portal. O RMMZit deve obter e validar o artefato oficial do Newt, gerenciar sua configuração protegida, registrar e recuperar o serviço do Windows, acompanhar o resultado e devolver atestação sem segredo. O Newt permanece o binário de túnel fornecido pelo projeto Pangolin, não um substituto do agente RMMZit.

Fluxo padrão: Portal escolhe empresa/dispositivo/Site → agente RMMZit recebe operação nativa autorizada → valida artefato oficial e instalação preexistente → aplica configuração Newt protegida → instala/inicia serviço Windows com auto-start → devolve comprovação verificável → Portal confirma túnel e API Syspro. O PowerShell copiável continua como fallback quando o agente não estiver disponível. Instalação remota com segredo permanece desabilitada até concluir as garantias de transporte, consumo único, binário confiável e prova funcional.
