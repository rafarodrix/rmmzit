# Integração futura — atendimento Chatwoot na Central Trilink

Status: proposta arquitetural registrada em 11/12/2026. Não implementada. A entrega atual da Tray não depende desta integração.

## Objetivo

Incorporar atendimento técnico na janela WebView2 existente do RMM-Zit, preservando o serviço, protocolo, inventário, acesso remoto e atualização originais. Não criar outro agente, serviço, motor de mensagens ou cadastro paralelo de empresas.

## Decisão proposta

Usar uma caixa de entrada dedicada de canal API do Chatwoot e uma interface própria na aba Atendimento. O Portal Trilink será a camada de autenticação, autorização e integração com Chatwoot, reutilizando o motor de conciliação existente. O widget oficial é alternativa a avaliar somente se atender aos requisitos de identidade, segurança e experiência; não carregar conteúdo remoto no WebView privilegiado que possui bindings nativos.

Referências oficiais para revisão na implementação:
- https://developers.chatwoot.com/
- https://www.chatwoot.com/docs/

## Identidade e conciliação

- Um contato técnico persistente por equipamento, associado à empresa já conciliada no Chatwoot. Não criar contato por abertura de janela ou conversa.
- Nome de exibição: empresa + hostname (ex.: Mundial Distribuidora · SERVIDOR-01). Nome não é chave de identidade.
- Chave externa proposta: identidade estável da instância RMM + identidade do dispositivo, com namespace próprio. Confirmar estabilidade e ciclo de vida no RMM antes de definir o formato definitivo.
- Resolver a empresa exclusivamente pelo vínculo autorizado no Portal; não associar por nome aproximado.
- Reutilizar o registro de identidades, regras de unicidade e conciliação Portal × Chatwoot. Validar suporte efetivo à associação de contatos a empresas na versão instalada.
- Atributos propostos, sujeitos ao contrato existente: portal_company_id, rmm_device_id, rmm_hostname, rmm_site, contact_origin. Identidade da instância também deve ser registrada; não duplicar campos canônicos existentes.
- Renomear equipamento atualiza nome de exibição sem criar outro contato. Transferência entre empresas, reinstalação, desativação e revogação precisam de política explícita; não reutilizar histórico de outra empresa.
- Contato técnico não equivale à identidade pessoal do funcionário. Em máquina compartilhada, não revelar histórico pessoal; exigir sessão individual para histórico privado ou restringir a sessão à conversa corrente conforme política aprovada. Não mesclar automaticamente com contatos WhatsApp.

## Arquitetura e segurança

Tray → Portal (sessão autenticada e limitada) → Chatwoot (integração de servidor).
O arquivo agent-status.json é fonte de apresentação, não prova de identidade. Não distribuir tokens administrativos Chatwoot, segredos de integração ou credenciais privilegiadas ao processo Tray. Revisar provisionamento e autenticação de dispositivo existentes antes de criar contratos novos. Sessões curtas, revogáveis, vinculadas ao dispositivo e empresa; credenciais protegidas pelo Windows quando necessário. Autorizar cada operação e conversa no backend, incluindo anexos e eventos em tempo real. Não aceitar IDs de empresa/conversa fornecidos pelo cliente como autorização. Isolar empresas, validar propriedade de conversa e limitar permissões. Sanitizar conteúdo recebido, não executar HTML remoto, abrir links externos no navegador com validação. Definir limites e tipos de anexos, proteção contra abuso, auditoria sem segredos e retenção de dados. Usar HTTPS. Evitar persistir histórico ou credenciais desnecessariamente na máquina.

## Experiência

- Visão geral: preservar interface compacta, informações técnicas sem duplicidade.
- Atendimento: conversa, estado de conexão, mensagens, envio e falhas recuperáveis; histórico somente dentro do escopo autorizado.
- Telefone (34) 99771-3731 e site https://www.ajuda.trilinksoftware.com.br permanecem alternativas mesmo se o chat estiver indisponível.
- Identificação automática do equipamento ao atendente, sem repetir dados na mensagem de cada interação.
- Tema claro/escuro, acessibilidade, foco, teclado, escala DPI e mensagens em português brasileiro.
- Não implementar tela paralela ou manter legado substituído. Sem dependências novas sem justificativa.
- Atendimento fora do horário, notificações, anexos e CSAT devem respeitar configuração central; não prometer presença de atendentes.

## Fluxo operacional

1. Usuário abre Atendimento; Tray estabelece sessão autenticada com Portal.
2. Portal valida dispositivo, empresa e escopo da sessão.
3. Portal resolve contato persistente e associação à empresa usando conciliação idempotente.
4. Recupera conversa autorizada ou cria nova conforme política de atendimento. Não criar conversa vazia por simples abertura de janela, se não exigido pelo canal.
5. Envia e recebe mensagens via integração Chatwoot; deduplicação por identificador de mensagem/operação, retry sem duplicar, reconexão e recuperação de eventos.
6. Atendente vê empresa, unidade, dispositivo e origem. Link futuro ao RMM exige autorização do atendente.
7. Encerramento e revogação encerram o acesso conforme política; preservar trilha de auditoria.

## Roadmap

| ID | Entrega | Prioridade | Critério de aceite |
| --- | --- | --- | --- |
| RMMCHAT01 | Caixa de entrada dedicada | P0 | Canal API homologado em ambiente de testes |
| RMMCHAT02 | Autenticação do dispositivo | P0 | Identidade verificada, sessão limitada e revogável |
| RMMCHAT03 | Conciliar empresa | P0 | Vínculo inequívoco pelo Portal, sem duplicatas |
| RMMCHAT04 | Contato persistente | P0 | Mesmo equipamento mantém identidade; concorrência não duplica |
| RMMCHAT05 | Associação à empresa | P0 | Contato vinculado à empresa correta; transferência segura |
| RMMCHAT06 | Aba Atendimento | P0 | UI integrada ao WebView existente, sem duplicar visão geral |
| RMMCHAT07 | Iniciar/recuperar conversa | P0 | Escopo autorizado e política de reabertura definida |
| RMMCHAT08 | Enviar/receber mensagens | P0 | Entrega e retry idempotentes, estados de erro |
| RMMCHAT09 | Tempo real | P0 | Reconexão, recuperação e isolamento dos eventos |
| RMMCHAT10 | Anexos | P1 | Tipos/tamanhos autorizados e acesso validado |
| RMMCHAT11 | Notificações na bandeja | P1 | Sem exposição de conteúdo privado em sessões compartilhadas |
| RMMCHAT12 | Link para equipamento | P1 | Acesso condicionado às permissões do atendente |
| RMMCHAT13 | Horários | P1 | Configuração central e mensagem fora do expediente |
| RMMCHAT14 | CSAT | P1 | Aproveitar fluxo nativo quando suportado |
| RMMCHAT15 | Segurança e testes | P0 | Isolamento entre dispositivos, empresas e usuários; testes de replay, revogação, anexos, reconexão e regressão Windows |

## Dependências e próximos passos

Primeiro revisar o Portal e sua integração atual (identidades, outbox, conciliação, autenticação e APIs). Validar documentação da versão do Chatwoot instalada e contratos do RMM. Definir política de máquinas compartilhadas e de conversas antes de disponibilizar histórico. Depois implementar RMMCHAT01–05 e RMMCHAT15 em conjunto com o backend, seguido de RMMCHAT06–09. Não bloquear a entrega visual atual por esta frente. Homologar Windows/WebView2, instalação, atualização assinada e compatibilidade upstream antes de distribuição. Não criar caixa de entrada ou alterar produção nesta etapa documental.

## Fora do escopo atual

Não implementar nesta etapa chat, novos endpoints, credenciais, alterações no Portal, alterações no Chatwoot ou distribuição do agente. Nenhuma funcionalidade deste roadmap deve ser considerada concluída apenas pela existência deste documento.
