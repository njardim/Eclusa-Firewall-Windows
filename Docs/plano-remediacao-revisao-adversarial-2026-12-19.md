# Plano de remediação: revisão adversarial da StrongWall (Gemini, 19/12/2026)

**Estado:** proposta para validação conjunta; nenhum código foi alterado.
**Base verificada:** `main` @ `8f655254f3adab55156e92964524641c3f7628fe`.
**Método:** cada achado do relatório foi confrontado com o código-fonte atual (ficheiro e linha indicados abaixo). Factos dependentes do tempo foram verificados na web a 19/12/2026. Não foi possível compilar nem executar em Windows a partir deste ambiente (contentor Linux): tudo o que depende de WFP, de `MpsSvc` ou do comportamento do kernel fica marcado como **experiência a correr em VM** (secção 6).

---

## 1. Sumário executivo

O relatório acerta na estrutura e erra na calibração. Quase todos os mecanismos que aponta existem de facto no código. A severidade, porém, está inflacionada de forma sistemática por dois motivos. Primeiro, o Gemini ignora que os filtros WFP da StrongWall são **persistentes** (`FWPM_FILTER_FLAG_PERSISTENT`, `StrongWallService.cs:1065`): parar o serviço não abre a rede, apenas congela a última política e desliga os mecanismos dinâmicos (pins, herança, wildcards). Segundo, mistura três modelos de ameaça diferentes, e por isso recomenda defesas que não protegem contra o adversário que pretende travar. O exemplo mais claro é "pedir a password em mais operações": contra malware que corre na sessão do utilizador, isso **aumenta** as oportunidades de capturar o segredo mais poderoso do sistema em vez de as reduzir.

O relatório tem também erros factuais verificáveis (secção 2). As citações de código não são fiáveis palavra a palavra e têm de ser relidas antes de cada correção.

A charneira de todo o plano é a decisão **D1, o modelo de ameaça**. Com `RequireAdminForChanges` ativo, qualquer alteração exige um cliente elevado (`StrongWallService.cs:3439`). Isso desativa de uma vez a maior parte dos vetores R-03/R-04 contra malware não elevado, incluindo uma `AutoLearnKey` roubada, e consegue-o através da fronteira que o Windows realmente impõe (níveis de integridade e UAC), não através de mais prompts de password.

Prioridades, por relação risco/custo:

1. **Correções baratas e de alto valor (Fase 1):** remover o bypass `#if DEBUG` e os artefactos Debug do CI; impor uma password mínima e um backoff real; validar as atualizações de `hosts`; espelhar fielmente as regras para a Windows Firewall; impedir que `AllowLocalSubnet` atue em `BlockAll`.
2. **Janela sem filtragem nas atualizações MSI (N-2, não detetada pelo Gemini).** É o único caso verificado em que a máquina fica realmente aberta.
3. **Exclusividade por aplicação (R-05):** pins, wildcards e herança por processos filhos.
4. **Remoção dos modos permissivos (R-02)** e consentimento para atualizações da base de dados (R-06), ambos sujeitos às decisões D2 e D6.

## 2. Fiabilidade do relatório: erros factuais verificados

| Afirmação do Gemini | Realidade verificada |
|---|---|
| 27 commits, 546 ficheiros, `Microsoft.Samples` dentro de `StrongWall/`, MsiSetup com 14 ficheiros | 53 commits, 520 ficheiros, `Microsoft.Samples/` na raiz, MsiSetup com 8 ficheiros |
| HEAD = "Merge … `codex/sync-windows-firewall-rules-with-strongwall`" | Hash correto; a mensagem real é `claude/windows-firewall-both-ways` |
| DACL do pipe concede `ReadWrite` a `BuiltinUsersSid` | Concede a `InteractiveSid` (`PipeServerEndpoint.cs:86-93`) |
| `IsAllowedWhileLocked` aceita `SET_PASSPHRASE` e trocas restritivas | Citação fabricada a partir da fusão de duas funções: `IsAllowedWithoutPassword` (sem password definida) e `IsAllowedWhileLocked` (`Settings.cs:373-422`). Com password definida, mudar a password **exige a antiga** (`AuthorizationOf` inclui `TwMessageSetPassword`) |
| PBKDF2 com 600 000 iterações e sal de 32 bytes | 512 000 iterações e sal de 16 bytes (`Settings.cs:160-164`) |
| `PinRecheckInterval` de 60 s | 30 min (`StrongWallService.cs:95`). Torna o R-11.1 **pior**, não melhor |
| `MessageType.INVALID_COMMAND` nunca usado | Usado em `PasswordSetup.cs:22` |
| `GetOpeningTag` morto | Só o método sem sufixo; `GetOpeningTagLength` é usado 5× em `RecursiveParser.cs` |
| `/autowhitelist` é código morto | É o tratamento deliberado de uma flag retirada, coberto por teste (`CmdLineArgs.cs:96-107`) |
| Substituir `Code.exe` por `powershell.exe` do System32 mantém o pin | Improvável: os binários do System32 têm em regra assinatura de **catálogo**, e `WinTrust` só aceita assinaturas embebidas (`WTD_CHOICE_FILE`). O ataque é real com binários Microsoft de assinatura embebida (`MSBuild.exe` do .NET Framework, `dotnet.exe`, `pwsh.exe`); ver R-05 |
| SHA-1 em `AllowedSha1` fragiliza a base de dados | Nenhum dos JSON em `Database/` usa `AllowedSha1` (0 ocorrências). Falsificar um hash existente exige uma segunda pré-imagem, não uma colisão |

Os 27 ficheiros de imagem órfãos foram confirmados por pesquisa independente. A recomendação do relatório fala em "17" porque exclui os 10 de `icon-src/`, o que é uma inconsistência interna.

## 3. Modelo de ameaça: a charneira

| Adversário | Exemplos | O que o defende realmente |
|---|---|---|
| **T1:** pessoa ao teclado sem a password | outro membro da família, colega | Password por alteração (já existe) |
| **T2:** malware não elevado (Medium IL) na sessão do utilizador | infostealer, loader | Fronteira de integridade e UAC: `RequireAdminForChanges` e controlador elevado. A password **não é** fronteira contra T2: pode ser lida da memória de um controlador Medium IL, capturada por keylogging ou forçada por tentativa e erro se for curta |
| **T3:** administrador ou SYSTEM malicioso | malware elevado | **Fora do alcance de qualquer firewall em user mode.** Pode parar o serviço pelo SCM sem passar pelo IPC, apagar filtros WFP e editar a Windows Firewall |

Consequências diretas para o plano:

- Exigir password no `STOP_SERVICE` por IPC (recomendação do Gemini em R-04.1) é teatro de segurança: um administrador não precisa do pipe para parar a proteção. *(Correção de 19/12/2026: a primeira versão deste plano dizia "um administrador faz `sc stop`". Isso está errado para builds Release, onde o serviço não aceita `SERVICE_ACCEPT_STOP` (`StrongWallService.cs`, só em `#if DEBUG`), pelo que `sc stop` falha. Mas um administrador pode terminar o processo (`taskkill /f`), desativar o serviço e reiniciar, ou apagar os filtros WFP diretamente. A conclusão mantém-se.)* A resposta certa é garantir que **parar não abre nada** (P2.2).
- Endurecer a Windows Firewall contra T3 (R-01.1) tem valor marginal. O espelho só protege contra falhas de **instalação** de filtros WFP, e não contra falhas de **geração** de regras, porque ambos derivam dos mesmos `RuleDef`. É útil, mas não é Crítico.
- Para administradores, o controlador já arranca elevado (`TASK_RUNLEVEL_HIGHEST`, `StrongWallDoctor.cs:294`), o que em princípio impede um processo Medium IL de lhe ler a memória `[inferência, confiança média, a confirmar na experiência E2]`. Para **contas standard**, que são precisamente a configuração de quem leva a segurança a sério, o controlador corre em Medium IL e fica exposto.

## 4. Matriz de verificação por achado

Legenda do veredito: **C** confirmado; **CR** confirmado com reservas ou correções; **P** parcial; **R** rejeitado.
Severidade: Gemini → revista. A ação remete para a secção 5.

| ID | Sub-achado | Ver. | Sev. | Notas que mudam a avaliação | Ação |
|---|---|---|---|---|---|
| R-01.1 | Regras `Allow` alheias intactas na WF | C (por desenho, README) | Crít. → **Média** | Só pesa se os filtros WFP da StrongWall faltarem, o que em regra exige T3. Risco operacional alto se mal implementado | P4.1 (D8) |
| R-01.2 | Perfis WF desligados não são reativados | C (`WindowsFirewall.cs:851-854`) | → Baixa-Média | Correção barata | P1.8 |
| R-01.3 | `Dispose()` repõe os defaults da WF ao parar | CR (`:290-308`, `StrongWallService.cs:2965`) | Crít. → **Média** | Os filtros WFP persistentes mantêm-se. Exceções dentro de `Run()` são apanhadas por mensagem; um crash real termina o processo sem `Dispose` e deixa ambas as barreiras fechadas | P2.2 |
| R-01.3b | SCM desiste após 8 falhas | C (`ServiceControlManager.cs:46,117`) | → Baixa | Intencional. Parado significa congelado, não aberto | P2.2 |
| R-01.4 | O espelho perde ICMP, endereços remotos e `LocalUserSid` | C (`WindowsFirewall.cs:199-226`) | → **Média** | O WFP continua a impor; só a 2.ª barreira fica mais larga. A API da WF suporta `IcmpTypesAndCodes`, as palavras-chave `DNS`/`DefaultGateway` e `LocalUserAuthorizedList` | P1.6 |
| R-02.1 | Modos `Disabled` e `AllowOutgoing` | C | Crít. → **Alta** (política) | Protegidos por password; não são um bypass. Violam as invariantes 1 e 4. `AllowOutgoing` persiste entre arranques (`StrongWallService.cs:2472-2477`) | P2.1 (D2) |
| R-02.2 | `AllowLocalSubnet` global, ativo em `BlockAll` e no arranque | C (`:191-200`, `:1290-1320`) | → **Alta** | Em `BlockAll` é um defeito de semântica, mesmo sendo "intended" | P1.2 e P2.1 |
| R-03.1 | IPC autenticado só pelo caminho do executável | CR | Crít. → **Alta** | O README já o declara sanity check. A fronteira real é a password, e a password não é fronteira contra T2 (secção 3) | P3.1 (D1) |
| R-03.2 | Bypass `#if DEBUG` e artefactos Debug publicados | C (`PipeServerEndpoint.cs:213-225`, `build.yml:159-164`) | → **Média** | Correção trivial | P1.1 |
| R-04.1 | `STOP_SERVICE` sem password | C | Crít. → Baixa | Teatro se for corrigido só no IPC (SCM). Resolve-se em P2.2 | P2.2 |
| R-04.2 | Cliques `Allow` no AutoLearn sem password | C (por desenho) | → **Média-Alta** | Malware com a chave pode pôr em fila o seu **próprio** prompt e autorizar-se. Com `RequireAdminForChanges` ativo, a chave fica inútil fora de um processo elevado | P3.2 (D1, D3) |
| R-04.3 | `LOCK` e trocas restritivas sem password | C (por desenho) | → **R** | Restringir não abre nada. Exigir password atrasa a resposta de emergência | Manter (D9) |
| R-04.4 | "Not now" no primeiro arranque | CR | → Baixa | Sem password, nenhuma alteração que abra acesso é aceite (`IsRefusedWithoutPassword`). O sistema fica na proteção de origem | Manter (D9) |
| R-04.5 | Sessão Manage, update, export, hook do rato, kill de processos | P | → Baixa | A password do Manage fica retida (R-12.2). As restantes operações não alteram a firewall; o `msiexec` pede UAC | P3.3 e D9 |
| R-04.6 | Password de 1 carácter; backoff volátil com teto de 30 s | C (`SetPasswordForm.cs:167`, `Settings.cs:166,233-241`) | → **Média-Alta** | Cerca de 2 tentativas por 30 s após 5 falhas, ou seja ~2 900 por dia. Uma password curta cai em horas por IPC a partir de T2 | P1.3 |
| R-05.1 | `ChildProcessesInherit` sem filtro | CR (`StrongWallService.cs:3199-3207`, `3305-3331`) | → **Alta** | Opt-in por exceção (desligado por omissão). Agravante não visto pelo Gemini: a regra herdada é por **caminho**, logo qualquer instância desse executável ganha rede enquanto a regra existir, e não só os descendentes | P2.5 (D5) |
| R-05.2 | Clonagem por wildcard aceita qualquer assinatura | C (`WildcardPathMatcher.cs:218-235`, `StrongWallService.cs:3088-3150`) | → **Alta** | O padrão foi consentido; o signatário não fica vinculado e não há verificação de `CodeRunnerPrograms` | P2.4 |
| R-05.3 | Pin vinculado só a `cert.Subject` | CR (`ExecutablePin.cs:165-215`) | → **Alta** | Exemplo corrigido na secção 2. A verificação de code runner não é repetida quando o pin bate certo | P2.3 (D4) |
| R-06.1 | Regra oculta `SELF_UPDATE_RULE_ID` | C (`StrongWallService.cs:215-254`) | → Baixa-Média | O WFP limita-a a tokens com Administrators ativo; existe mesmo com `AutoUpdateCheck` desligado | P2.6 |
| R-06.2 | Atualização silenciosa de `profiles.json` e `hosts` | C (`:2242-2325`, `ServerConfiguration.cs:228`) | → **Alta** | Assinada (ECDSA P-256), mas altera as regras efetivas das special exceptions ativas sem consentimento. Amplifica o comprometimento da chave de assinatura | P2.6 (D6) |
| R-06.3 | MSI sem Authenticode aceite se o exe também não estiver assinado | C (por desenho, README) | → Média-Baixa | A âncora de confiança é a chave ECDSA embebida | P3.4 (D7) |
| R-07.1 | Filtros boot-time DHCP/NDP incondicionais | C (`:1322-1364`) | Alta → **Baixa** | A janela pré-BFE não é alcançável por malware em user mode. É uma incoerência com o opt-out, barata de corrigir | P1.5 |
| R-07.2 | `WSL_2` abre o adaptador a todos os processos | C (por desenho, opt-in) | → Média-Baixa | A correção do Gemini (restringir a `vmwp.exe`/`wslservice.exe`) **partiria** o tráfego anfitrião↔WSL, que vem de processos arbitrários | P2.8 |
| R-07.3 | "Unblock all (recommended)" | P | → Baixa | O botão por omissão já é "apenas o selecionado" (`AppDatabase.cs:136`). *Correção: o rótulo visível já é "Also unblock the related files" nas 18 línguas; só o nome interno da chave (`UnblockAppUnblockAllRecommended`) diz "Recommended". O Gemini leu o nome da chave, e esta matriz repetiu-o sem verificar o valor* | P1.10 (nada a fazer) |
| R-08 | SHA-1 e identidade só por Subject | P | Média → **Baixa** | SHA-1 não é usado. A identidade só escolhe o perfil sugerido; o utilizador continua a consentir | P5.6 |
| R-09 | Duplicados e `INetFwRules::Remove` | CR | → Baixa-Média | A semântica de `Remove` com nomes repetidos **não está documentada** (pesquisa abaixo): o código tem de ser robusto a ambas | P1.7 |
| R-10 | WiX via Chocolatey; Dependabot incompleto | C | → **Média** | Agravante: `System.Text.Json 8.0.5` está em produção e o .NET 8 chegou ao fim de suporte a 10/11/2026 `[facto, fonte abaixo]`. Que o pacote NuGet 8.x deixou de receber correções é `[inferência]` | P1.9 |
| R-11.1 | 256 watchers e cache por tamanho e datas | C (`:568-614`, `:646`) | → **Média** | Corte silencioso; fora do teto, a janela chega a 30 min | P2.7 |
| R-11.2 | `CacheOnlyUrlRetrieval`; só assinatura embebida | C | → Baixa | Escolha deliberada (evita deadlock de rede); falha no sentido fechado | Documentar |
| R-11.3 | `ObjectManager` ignora o NTSTATUS | CR | → Baixa | Não é fuga de handles: é erro diagnosticado tarde | P5.4 |
| R-11.4 | `PathMapper`: `WaitOne()` sem timeout | C | → Baixa-Média | Bloqueio possível se a ThreadPool se esgotar | P5.4 |
| R-12.1 | `IsValidAutoLearnKey` manual | C | → Nit | Chave de comprimento fixo (44 caracteres) e IPC com jitter: inexplorável na prática. Reutilizar `FixedTimeEquals` | P5.2 |
| R-12.2 | `managePassword` retida durante o Manage | C (`StrongWallController.cs:802-859`, documentado) | → Média-Baixa | Relevante para controladores Medium IL (contas standard) | P3.3 |
| R-13 | O(N²) e enumeração COM | CR | Média → **Baixa** | N (número de exceções) é tipicamente < 300: O(N²) é irrelevante. A enumeração COM a cada alteração tem custo real, mas não está medida | P5.7 (medir primeiro) |
| R-14 | Duplicações | C | Baixa | `build.ps1` vs `build.yml` é o único item com risco de divergência de release | P5.5 |
| R-15 | Código morto e órfãos | P | Baixa | Correções na secção 2 | P5.1 |
| R-16 | `catch { }` mudos | C | Baixa | Prioridade em `WindowsFirewall` e `PathMapper` | P5.3 |
| **N-1** | Atualizações de `hosts` sem validação de destino | **novo** | **Média** | `HostsFileManager.UpdateCustomHostsSelfCopy` aceita qualquer conteúdo. Uma atualização assinada mas comprometida pode **redirecionar** domínios (DNS hijack em todo o sistema), não apenas bloqueá-los. O conteúdo atual é seguro: 13 119 entradas para `0.0.0.0` | P1.4 |
| **N-2** | Janela sem filtragem em cada upgrade MSI | **novo** | **Alta** | `RemoveExistingProducts After='InstallValidate'` (`Product.wxs:121`) corre o `/uninstall` da versão antiga, que apaga os objetos WFP persistentes e repõe a WF (`StrongWallDoctor.cs:198-213`) antes de a nova versão instalar e arrancar o serviço. Durante segundos não há nenhuma barreira, em cada atualização | P1.11 |

## 5. Plano por fases

Cada fase corresponde a um ou mais PRs independentes, sempre com testes MSTest onde a lógica é pura (o CI `windows-2025` já os corre) e validação em VM onde toca em WFP ou WF. **Toda a string nova de UI exige as 18 traduções**, porque o CI corre `resx-optimizer /compare`: isto pesa no esforço de qualquer item com UI. README e Changelog são atualizados em cada fase, porque várias afirmações do README deixam de ser verdade.

Esforço: **S** < 1 dia · **M** 1–3 dias · **L** > 3 dias (sem contar traduções e testes em VM).

### Fase 0: pré-requisitos (sem alterações de comportamento)

- **P0.1** Correr as experiências E1–E5 (secção 6). Os seus resultados alteram P1.6, P1.7, P3.1 e P1.9.
- **P0.2** Aprovar as decisões D1–D10 (secção 7).

### Fase 1: correções baratas e de alto valor (recomendo avançar já)

| Item | Achados | Alteração | Testes | Esf. |
|---|---|---|---|---|
| **P1.1** | R-03.2 | Remover `#else return true;` de `AuthAsServer`. Em Debug, manter apenas o caminho de ficheiros, nunca a autenticação nem as ACLs: substituir os `#if !DEBUG` em `FilesystemProtection` por uma flag de runtime explícita e auditável. `upload-artifact` só com `matrix.configuration == 'Release'` | Revisão de build Debug; CI | S |
| **P1.2** | R-02.2 | `AllowLocalSubnet` deixa de atuar em `BlockAll` e nos filtros boot-time (interino até P2.1) | Teste de `CreateDefaultRules` por modo | S |
| **P1.3** | R-04.6 | Comprimento mínimo da password (proposta: 10 caracteres, validado no serviço e não só no formulário); backoff exponencial até 15 min (em vez de 30 s); contador e `CooldownUntil` persistidos num ficheiro em `ProgramData` com ACL SYSTEM-only (o DPAPI não acrescenta nada aqui: a ameaça é reiniciar o contador, não lê-lo) | Unitários de `PasswordLock` (persistência, teto, reinício) | M (+ traduções) |
| **P1.4** | N-1 | Validar cada linha de um `hosts` atualizado: só destinos `0.0.0.0`, `127.0.0.1`, `::1`, `::` e as linhas-padrão de loopback/multicast; um ficheiro que falhe a validação é rejeitado na íntegra | Unitários com ficheiros válidos e maliciosos | S |
| **P1.5** | R-07.1 | Filtros DHCP condicionados a `Windows_DHCP_Client` e NDP a `Filtered_ICMP_Traffic`. Estreitar DHCPv6 para `ff02::1:2` à saída e `fe80::/10` à entrada. DHCPv4 fica como está até E5 provar que restringir a broadcast não parte a renovação unicast no arranque | Unitário do construtor de condições; VM com DHCP | S-M |
| **P1.6** | R-01.4 | Espelhar `IcmpTypesAndCodes` (normalizando `"1"` → `"1:*"`), `RemoteAddresses` (palavras-chave `DNS` e `DefaultGateway`, IPs e CIDRs) e `LocalUserSid` → `INetFwRule3.LocalUserAuthorizedList`. Restrição de segurança: se E3 mostrar que a palavra-chave da WF **não** coincide com o conjunto da StrongWall, cai-se para a forma mais larga, para nunca bloquear na WF o que a StrongWall permite (invariante já documentada em `OutboundAllow`) | Unitários de `CollectPermissions`; VM: DNS, DoH, DoT e ping | M |
| **P1.7** | R-09, R-16 | Um único predicado `IsOwnRule` (prefixo `StrongWall Compat` **ou** `Grouping == "StrongWall"`) usado em `DisableMpsSvc` e `RestoreMpsSvc`. Remoção por nome em ciclo até a contagem chegar a zero (robusto a ambas as semânticas de `Remove`). `try/catch` por item com log limitado | VM: duas regras homónimas, uma adulterada | S |
| **P1.8** | R-01.2 | Forçar `FirewallEnabled[profile] = true` salvo `GP_OVERRIDE` (reportado como hoje) | VM | S |
| **P1.9** | R-10 | Adicionar `nuget` e `github-actions` ao Dependabot. Migrar `System.Text.Json` para a linha suportada (10.x), condicionado a E4 confirmar compatibilidade com net48. WiX com SHA-256 fixo no workflow, em vez do Chocolatey *(implementado a partir do pacote `wix` 3.14.1 do nuget.org, cujo SHA-512 coincide com o do catálogo do nuget.org)* | CI completo | S-M |
| **P1.10** | R-07.3 | Rótulo "Unblock all (recommended)" → "Unblock all related programs" | resx ×18 | S |
| **P1.11** | N-2 | Separar `/uninstall` em duas ações: remoção real (`NOT UPGRADINGPRODUCTCODE`), que apaga os objetos WFP e repõe a WF, e remoção para upgrade (`UPGRADINGPRODUCTCODE`), que só para o serviço e mantém WFP, regras WF e defaults. O novo `/install` reutiliza o provider e a sublayer persistentes. **Limitação:** a primeira atualização após esta correção ainda corre o `/uninstall` da versão antiga (a sequência fica gravada no MSI instalado); só as seguintes ficam fechadas | VM: upgrade com captura de tráfego durante a janela; rollback de upgrade falhado | M |

### Fase 2: política e exclusividade por aplicação (dependem de D2–D6)

- **P2.1 (R-02; D2): remover `Disabled`, `AllowOutgoing` e `AllowLocalSubnet`.** O serviço rejeita `MODE_SWITCH` para os modos retirados. Os valores do enum mantêm-se, marcados obsoletos, para desserializar configurações antigas. Migração `ConfigVersion 2 → 3`: `StartupMode` legado passa a `Normal` e `AllowLocalSubnet` a `false`, com notificação na bandeja (reutilizando o mecanismo de `Upgrade` que já devolve as special exceptions desligadas). A importação `.sws`/`.tws` é sanitizada da mesma forma. Limpeza de `HyperVFirewall`, `GetForwardingPolicy`, `IsRestrictingModeSwitch`, menus, recursos e 18 resx. Quem precisar de LAN usa `LocalNetworkOnly` por aplicação. **L**
- **P2.2 (R-01.3, R-04.1): parar significa congelar, não abrir.** `WindowsFirewall.Dispose()` deixa de chamar `RestoreMpsSvc`; só a desinstalação real o faz (o `RemoveAfterUninstall` corre noutro processo, onde `Active` é falso, por isso já funciona). Opcional, recomendado: numa paragem ordenada, reinstalar o conjunto sem as permissões de exceções com pin, porque sem o serviço nenhum pin é verificado (falha fechada para executáveis em pastas graváveis). Recuperação SCM: `RESTART` 15 s ×3, 60 s ×3 e por fim 300 s. Como o SCM repete a última ação, o resultado são reinícios indefinidos a cada 5 min, sem o efeito "loop a cada 15 s" que motivou o limite atual. **M**
- **P2.3 (R-05.3; D4): pins.** O pin passa a guardar Subject **e** Issuer do certificado folha, mais `OriginalFilename` e `InternalName` do `VS_VERSION_INFO` (cobertos pela assinatura, logo não falsificáveis sem a quebrar). `Matches` repete `CodeRunnerPrograms.Is(path)` sempre. Opção por exceção "pin estrito" (SHA-256). Migração: pins antigos só com Subject são recalculados no próximo arranque se o ficheiro atual ainda corresponder ao Subject antigo e não for code runner; caso contrário, bloqueio e notificação. **M**
- **P2.4 (R-05.2): wildcards.** O clone só é criado se o novo ficheiro tiver o mesmo signatário, segundo o pin do template (critérios de P2.3), e não for code runner. O clone herda o pin. Fora de pastas protegidas por UAC, deixa de bastar "qualquer assinatura válida". **S-M**
- **P2.5 (R-05.1; D5): herança por processos filhos.** Recomendação: **remover** (a herança por caminho é estruturalmente incompatível com a invariante 4). Alternativa: excluir code runners e exigir que o filho esteja em pasta só de administradores ou tenha o mesmo signatário do pai, com regras sempre temporárias e removidas quando o pai termina. Migração: exceções com a flag perdem-na, com notificação. **S** (remover) / **M** (restringir)
- **P2.6 (R-06.1, R-06.2; D6): atualizações.** A verificação automática pode continuar a notificar. A **aplicação** de um `profiles.json` novo calcula o diff das regras efetivas das special exceptions **ativas**; se o diff não estiver vazio, a versão nova fica pendente até o utilizador a aprovar com password no Manage. O `hosts` aplica-se automaticamente, mas só depois de P1.4. `SELF_UPDATE_RULE_ID` só existe com `AutoUpdateCheck` ativo ou durante uma verificação manual, e passa a ser visível na lista de special exceptions. **M**
- **P2.7 (R-11.1): watchers.** Ao ultrapassar o teto: registo em log, mais uma re-verificação dos pins não vigiados a cada 60 s em vez de 30 min. Acrescentar o `FileId` NTFS e o `ChangeTime` à `PinCheck`. Alternativa estrutural: um watcher recursivo por raiz de perfil. **S-M**
- **P2.8 (R-07.2): WSL 2.** Confirmação ao ativar (como no BITS) e rótulo explícito: "todos os programas deste PC comunicam com o WSL 2". Não restringir a `vmwp.exe`: partiria o caso de uso. **S** (+ traduções)

### Fase 3: arquitetura de autorização (depende de D1, D3 e D7)

- **P3.1 (R-03.1): `RequireAdminForChanges` ativo por omissão nas novas instalações** e proposto às existentes. Para administradores, o controlador já é elevado (sem prompt extra). Para contas standard, cada alteração passa a pedir credenciais de administrador no secure desktop do UAC, que é o único canal de entrada robusto contra T2. Ajuste necessário: as trocas **restritivas** (Block all, sair do AutoLearn) passam a ser aceites de clientes não elevados, como o `LOCK` já é (`StrongWallService.cs:3439`), para não travar a resposta de emergência. Risco a pesar: um controlador elevado torna-se um alvo de maior valor, e qualquer defeito nele corre elevado. **M**
- **P3.2 (R-04.2; D3): AutoLearn.** Com P3.1, uma chave roubada é inútil fora de um processo elevado. Endurecimento adicional: expiração por inatividade (proposta: 15 min), revogação no bloqueio da sessão (`WTS_SESSION_LOCK`) e vínculo à sessão do controlador que a recebeu. Opção "pedir a password em cada Allow" para quem queira a invariante 2 literal, com o custo explícito na UI. **M**
- **P3.3 (R-12.2, R-04.5): segredos.** O Manage pede a password ao **aplicar**, não ao abrir. Limpar a `_autoLearnKey` quando a sessão bloqueia. Registo de que `string` em .NET não é apagável, pelo que o objetivo é encurtar a vida do segredo e não "zerá-lo". **S-M**
- **P3.4 (R-06.3; D7): Authenticode obrigatório nas releases** (CI falha uma release com tag sem `CODESIGN_PFX_BASE64`) e no atualizador, **se** houver certificado de code signing. Sem certificado, o estado atual é o correto e deve ficar documentado como tal. **S**

### Fase 4: segunda barreira estrita (R-01.1; D8)

- **P4.1** Desativar as regras `Allow` ativas que não são da StrongWall, guardando primeiro um manifesto da identidade **única** de cada regra. O `INetFwRule.Name` da COM não é único; usar `MSFT_NetFirewallRule.InstanceID` (`root/StandardCimv2`) apenas no `PersistentStore` local. As regras de GPO não se alteram localmente e são reportadas. A ressincronização desativa também as regras que forem surgindo (instaladores e Windows Update), e a desinstalação real repõe o manifesto. Riscos: guerras de reescrita com aplicações que recriam as suas regras; atualizações do Windows que reativam grupos; reposição imperfeita se o manifesto se perder. **Recomendação: opt-in numa primeira release, ativo por omissão só depois de um período de uso em VM e em máquina real.** **L**

### Fase 5: higiene (baixo risco, PRs separados)

- **P5.1** Remover o código morto confirmado (`Engine.GetSessions/GetProviders/GetSublayers` e as três coleções, `FileLocker.GetStream(string)`, `PackageIdFilterCondition.FromPackageFamilyName`, `ParserVariable.GetOpeningTag()`, os métodos de `WindowFlasher` não usados, `ServiceBase.Pause/Continue/RequestAdditionalTime`, o bloco `#if false` em `NetEventSubscription`) e o recurso `YouAreAboutToEnterLearningMode` dos 18 resx. Mover `icon-src/` para `Docs/artwork/` e remover os 17 ícones órfãos. **Manter** `INVALID_COMMAND` e `/autowhitelist`.
- **P5.2** `IsValidAutoLearnKey` passa a usar `Pbkdf2.FixedTimeEquals` (exposto como `internal`).
- **P5.3** Substituir os `catch { }` em `WindowsFirewall` e `PathMapper` por log com limitação de frequência.
- **P5.4** `ObjectManager`: verificar o NTSTATUS e lançar `NtStatusException`. `PathMapper`: `WaitOne(timeout)`, servindo o mapa anterior enquanto se reconstrói.
- **P5.5** Unificar `Hasher.HashFile` e `ExecutablePins.HashSha256` (`FileShare.ReadWrite | Delete`) e a raiz de perfis. O workflow passa a chamar `build.ps1` só **depois** de P1.9 e numa release de teste, porque mexe no pipeline de assinatura.
- **P5.6** Retirar o suporte a `AllowedSha1` (não usado) ou migrá-lo para SHA-256. Recusar o reconhecimento automático de componentes sem identidade criptográfica em pastas graváveis.
- **P5.7** Medir com o `HierarchicalStopwatch` existente o custo de `DisableMpsSvc` por alteração antes de otimizar R-13. Só se justifica *debounce* ou cache se a medição mostrar latência percetível.
- **P5.8** Migrar a geometria dos formulários antigos para `WindowPlacement.Remember`.

## 6. Experiências a correr em VM Windows antes da implementação

Não consigo correr nenhuma delas a partir deste ambiente. São curtas e decidem pontos que hoje são inferência.

| # | Pergunta | Procedimento | Decide |
|---|---|---|---|
| E1 | `INetFwRules::Remove(name)` remove uma ou todas as regras homónimas? | Criar duas regras com o mesmo nome, chamar `Remove` uma vez e ler `Count` | P1.7 (o código fica robusto a ambas, mas o teste fixa o comportamento) |
| E2 | Um processo Medium IL consegue `OpenProcess(PROCESS_VM_READ)` sobre o controlador elevado? E um keylogger Medium IL (`GetAsyncKeyState`, `WH_KEYBOARD_LL`) capta teclas numa janela elevada? | Programa de teste nos dois cenários | P3.1 e o argumento central de D1 |
| E3 | As palavras-chave `DNS` e `DefaultGateway` da WF coincidem com os conjuntos que a StrongWall calcula (incluindo DoH e DoT)? | Comparar com interfaces múltiplas, VPN ativa e DNS manual | P1.6 |
| E4 | `System.Text.Json` 10.x funciona em net48 com o `SourceGenerationContext` atual? | Compilar e correr a suite | P1.9 |
| E5 | DHCPv4 restrito a broadcast no arranque parte a renovação (INIT-REBOOT) ou um relay? | Reiniciar a VM com lease válida e com servidor DHCP noutra sub-rede | P1.5 |

## 7. Decisões a validar

| # | Decisão | Recomendação | Porquê |
|---|---|---|---|
| **D1** | Modelo de ameaça | Defender T1 com password, T2 com elevação/UAC (P3.1); declarar T3 fora do âmbito no README | É a única combinação que corresponde a fronteiras reais do Windows |
| **D2** | Remover `Disabled`, `AllowOutgoing` e `AllowLocalSubnet` | Remover os três | Coerente com as invariantes 1 e 4; a LAN passa a ser por aplicação |
| **D3** | AutoLearn: chave de sessão endurecida ou password em cada Allow | Chave endurecida (P3.2) por omissão; password por Allow como opção | Mais prompts significam mais oportunidades de capturar a password mestra; com D1, a chave já não serve a T2 |
| **D4** | Pins: signatário + identidade ou hash sempre | Signatário + Issuer + `OriginalFilename` + verificação de code runner; hash como opção por exceção | Hash sempre obriga a novo consentimento em cada atualização de VS Code, Chrome por utilizador, Discord… |
| **D5** | Herança por processos filhos | Remover | A regra por caminho é incompatível com a exclusividade por aplicação |
| **D6** | Atualização automática da base de dados | Notificar sempre; aplicar automaticamente só se não alterar as regras efetivas ativas; caso contrário, aprovação com password | Fecha a amplificação de um comprometimento da chave sem perder atualizações |
| **D7** | Authenticode | Depende de ter (ou querer pagar) um certificado de code signing | Sem certificado, a âncora ECDSA é o correto |
| **D8** | Segunda barreira estrita | Opt-in primeiro, por omissão depois | Valor de segurança marginal (secção 3) contra risco operacional alto |
| **D9** | Âmbito da invariante 2 | A password cobre operações que **abrem** ou alteram política; operações só restritivas (Block all, Lock, sair do AutoLearn) e não-firewall (ver ligações, terminar um processo do próprio utilizador) ficam sem password | Exigir password para restringir atrasa a resposta de emergência sem ganho |
| **D10** | `STOP_SERVICE` | Manter admin-only sem password; garantir via P2.2 que parar não abre nada | Um administrador contorna o IPC: termina o processo, desativa o serviço ou apaga os filtros WFP (o SCM não para o serviço em Release; ver correção na secção 3) |

## 8. Registo de âmbito

- **Rejeitado:** exigir password para `LOCK` e trocas restritivas (R-04.3); restringir `WSL_2` a `vmwp.exe`/`wslservice.exe` (R-07.2); otimizar O(N²) sem medição (R-13.1); recuperação SCM com reinícios a cada 15 s para sempre (substituída por intervalos crescentes).
- **Diferido:** unificar `build.ps1` e `build.yml` (P5.5, depois de P1.9); a segunda barreira estrita como comportamento por omissão (P4.1).
- **Fora do âmbito declarado:** atacantes administradores ou SYSTEM (T3).
- **Não verificado aqui:** tudo o que depende de execução em Windows (secção 6). A suite MSTest não foi corrida neste ambiente.

## 9. Execução da Fase 1 (19/12/2026)

Aprovada pelo utilizador ("ok", D1–D10 por omissão). Ramo `claude/sleepy-mccarthy-07e2pz`. Testes novos em `StrongWall.Tests/Phase1HardeningTests.cs`.

**Verificação:** CI do GitHub em `windows-2025`, run 50492792510 (commit `b36465c`): Debug e Release compilam, 71/71 testes MSTest passam (Release e Debug), `resx-optimizer /compare` passa, e os MSI x86/x64/ARM64 e o ZIP portátil são gerados. A run anterior (50492474419) falhou só no MSI, porque o System.ValueTuple 4.6.x já não traz DLL para net471+; corrigido. **Não verificado:** comportamento em Windows real (WFP, Windows Firewall, upgrade MSI), ou seja, as experiências E1–E5. Os testes unitários cobrem a lógica, não as APIs COM e WFP.

| Item | Estado | Notas |
|---|---|---|
| P1.1 | Parcial | `AuthAsServer` deixou de aceitar tudo em Debug; o CI só publica binários Release. **Não feito:** trocar os `#if !DEBUG` de ACL e caminhos por uma flag de runtime. Com os artefactos Debug fora do CI, o risco residual é de desenvolvimento local |
| P1.2 | Feito | `LocalSubnetAllowedIn(mode, option)`: nunca em Block all, em runtime e no arranque |
| P1.3 | Feito | Mínimo de 10 caracteres (serviço, `SetPasswordForm`, `SettingsForm`; recurso `PasswordTooShort` nas 18 línguas). Backoff de 2 s a 900 s. Contador e cooldown em `pwd.attempts` (ACL SYSTEM/Admins), com o cooldown lido limitado a 900 s. Uma password antiga mais curta continua a funcionar |
| P1.4 | Feito | Uma atualização do `hosts` com uma entrada que não seja de bloqueio é recusada inteira; a cópia compacta também descarta essas entradas |
| P1.5 | Feito | DHCP de arranque só com `Windows_DHCP_Client`; NDP só com `Filtered_ICMP_Traffic`; DHCPv6 para `ff02::1:2` à saída e `fe80::/10` à entrada. DHCPv4 sem alteração até E5 |
| P1.6 | Feito, com recuo | ICMP (uma regra por tipo, `tipo:*`), endereços e CIDRs explícitos, `LocalUserSid` → `LocalUserAuthorizedList` (SDDL). `DNS`/`DefaultGateway` continuam largos até E3. **Incerteza documental:** a documentação COM não define o separador tipo/código nem o formato de `LocalUserAuthorizedList`. Por isso, se a WF recusar um destes limites, a regra fica sem esse limite (registado), nunca mais estreita. E2/E3 confirmam |
| P1.7 | Feito | `IsOwnRule` (prefixo **ou** grupo) usado na sincronização e na remoção; `RemoveAllNamed` robusto às duas semânticas de `Remove`. Muda comportamento: uma regra de terceiros cujo nome só contenha "StrongWall" deixa de ser apagada |
| P1.8 | Feito | Perfil desligado volta a ser ligado, salvo `GP_OVERRIDE` |
| P1.9 | Feito | STJ 10.0.16, System.Memory 4.6.3 (+ `System.IO.Pipelines.dll` no MSI), MSTest 4.5.3, Test SDK 18.13.0, Nullable 1.3.1, WiX por hash, Dependabot `nuget` e `github-actions`. O WiX v3 está sem suporte da comunidade desde 2025-02-06: migrar para v6+ é uma decisão à parte (licença/OSMF) |
| P1.10 | Nada a fazer | Ver correção na matriz |
| P1.11 | Feito | `/uninstall-upgrade` e condições `UPGRADINGPRODUCTCODE` no MSI. Só protege a partir do segundo upgrade depois desta versão. Durante o upgrade, a WF continua a ser reposta ao parar o serviço (R-01.3, Fase 2); os filtros WFP mantêm-se |

## 10. Execução da Fase 2 (19/12/2026)

Pedida pelo utilizador ("avança com a fase 2"), com D2–D6 aprovadas por omissão. Mesmo ramo e mesmo PR (#14). Testes novos em `StrongWall.Tests/Phase2HardeningTests.cs`.

**Verificação:** CI do GitHub em `windows-2025`, run 50514232829 (commit `205b41a`): Debug e Release compilam, os 95 testes MSTest passam (Release e Debug), `resx-optimizer /compare` passa, e os MSI e o ZIP são gerados. A run do primeiro commit do P2.6 (50513453552) falhou a compilar: `new TwMessageApplyDatabaseUpdate(null)` era ambíguo com o construtor de cópia do record (CS0121). O verificador de sintaxe local não deteta erros semânticos. Foi corrigido em `8666f30`. **Não verificado:** comportamento em Windows real, ou seja, as experiências E1–E5, e agora também a interface (o aviso do Manage, as tooltips, a disposição da nova checkbox) e a paragem do serviço com a Windows Firewall a manter as regras.

| Item | Estado | Notas |
|---|---|---|
| P2.1 | Feito, com alargamento | Saem os modos `Disabled` e `AllowOutgoing` e a opção `AllowLocalSubnet` (menus, handlers, 4 mensagens × 18 línguas, ícone vermelho, `ForwardingPolicy.NotFiltered`, `LocalSubnetAllowedIn`). Os valores ficam no enum e na configuração com `[Obsolete]`, para as configurações antigas carregarem. **Desvio:** a limpeza (`ClearRetiredModes`) não fica presa à migração de versão: corre em cada arranque e em cada `PUT_SETTINGS`, e por isso cobre controladores antigos, ficheiros importados e configurações já na v3. **Alargamento:** `MODE_SWITCH` recusa também `Unknown`, e todos os modos instalam o "Block everything" por omissão. Antes, um modo inesperado ficava sem bloqueio por omissão (falha aberta latente). O aviso único `RetiredModesNotice` (18 línguas) cita os rótulos antigos e aponta para "Restrict to local network". O rótulo búlgaro dessa opção dizia o contrário ("bloqueia a rede local") e foi corrigido. Os rótulos ru/tr são ambíguos e ficam para revisão nativa |
| P2.2 | Feito, parcial | `WindowsFirewall.Dispose()` já não repõe a WF: parar ou falhar deixa-a a bloquear com as regras da StrongWall, e só a desinstalação (`RemoveAfterUninstall`) a repõe. Recuperação SCM 15 s ×3, 60 s ×3, depois 300 s sem limite. Fecha o resíduo do P1.11 (a WF era reposta ao parar o serviço num upgrade). **Não feito:** o opcional "numa paragem ordenada, reinstalar sem as permissões com pin". Recuperação manual de uma desinstalação a meio: `StrongWall.exe /uninstall` como administrador (ou `netsh advfirewall reset`, que apaga também as regras de terceiros), documentada no README |
| P2.3 | Feito, com desvio | O pin guarda Subject, Issuer, `OriginalFilename` e `InternalName`. A opção "Only this exact file" força o SHA-256. Os pins antigos são refeitos (`NeedsRepin`) enquanto o ficheiro ainda corresponder. **Desvio:** em vez de `Matches` reavaliar sempre `CodeRunnerPrograms`, o pin regista se o programa permitido já era um code runner (permitido no Manage, depois do aviso). `Matches` recusa um code runner só quando o pin não o previa; de outro modo, o PowerShell permitido de propósito ficaria bloqueado. **Risco:** uma troca do certificado intermédio do editor bloqueia a app até nova permissão |
| P2.4 | Feito | `DecideWildcardClone`: nunca para um code runner nem contra um pin exato; em pasta gravável exige o pin de signatário do template (P2.3), e o clone aí criado também leva pin. Recusas registadas em log |
| P2.5 | Feito | Herança por processos filhos retirada, incluindo o watcher WMI de arranque de processos e `ADD_TEMPORARY_EXCEPTION`. Configuração v3: a flag é limpa (também em `PUT_SETTINGS`), com aviso único a nomear os programas |
| P2.6 | Feito, com desvios | Uma base de dados descarregada é comparada entrada a entrada para as special exceptions em uso (e a lista de portos maliciosos, se ativa). Se nada muda, é instalada como antes; se muda, fica em `profiles.json.pending` (ACL só de leitura), o tabuleiro avisa e o Manage pergunta depois da password (`APPLY_DATABASE_UPDATE`, com password). **Desvio 1:** compara a definição serializada, não as regras efetivas. É mais estrito (qualquer alteração espera, mesmo inócua), conservador por desenho. **Desvio 2:** a visibilidade da regra de auto-update é uma tooltip na opção *Automatically check for updates*, não uma special exception à parte: dois controlos para a mesma regra contradiziam-se. A regra só existe com a opção ligada; com ela desligada, o botão *Update* do Manage (ou `StrongWall.exe update`) pede `SELF_UPDATE_WINDOW` (só administradores, sem password: abre apenas o 443 do próprio StrongWall para administradores, durante 10 min, e o administrador está fora do modelo de ameaça). **Não feito:** mostrar no aviso o detalhe do que muda (portos, programas); só nomeia as entradas |
| P2.7 | Feito | `PinFileState` (número de série do volume, índice do ficheiro, ChangeTime, além do tamanho e das datas). Acima do teto de 256 pastas, regista uma vez por pasta e re-verifica as pastas não vigiadas a cada tique de minuto (intervalo de 55 s, para nunca saltar um tique). **Não feito:** o watcher recursivo por raiz de perfil (alternativa estrutural) |
| P2.8 | Feito | Confirmação ao ligar o WSL 2 e nome explícito nas 18 línguas. Não restringido a `vmwp.exe` (partiria o caso de uso) |

**Riscos que ficam:**
- Uma escrita no próprio ficheiro que reponha o ChangeTime exige privilégios que um processo comum não tem, mas não foi testada (P2.7).
- Os pins antigos de code runners permitidos de propósito antes de P2.3 não têm a marca `CodeRunner` e ficam bloqueados até nova permissão (é o lado seguro, mas é uma regressão de usabilidade).
- Se a nova checkbox do pin exato não for mostrada, pode ficar uma lacuna de 23 px na janela (cosmético, não verificado).
- Todas as traduções novas são minhas e precisam de revisão nativa.
- O `SELF_UPDATE_WINDOW` é pedido pelo atualizador em melhor esforço: se o serviço não responder, a verificação manual falha como antes e diz que falhou.

## 11. Execução da Fase 3 (20/12/2026)

Pedida pelo utilizador ("avança para a fase 3 num pr à parte"), num ramo próprio (`claude/phase3-authorization`, criado a partir do ramo das Fases 1 e 2) e num PR separado. Testes novos em `StrongWall.Tests/Phase3HardeningTests.cs`.

**Verificação:** CI do GitHub em `windows-2025`, disparado à mão no ramo (`workflow_dispatch`, porque o workflow só corre em PRs para `main`), run 50622985557 (commit `f6908dd`): Debug e Release compilam, os 114 testes MSTest passam nas duas, `resx-optimizer /compare` passa, e os MSI e o ZIP são gerados. As duas execuções anteriores falharam por erros meus nos testes novos, não no código da aplicação, que compilou nas duas: inferência genérica errada em `Deserialize` (CS0311, run 50622494560) e duas configurações de teste sem perfil ativo, que o getter de `ActiveProfile` recusa ao serializar (run 50622700851). Nenhum teste foi saltado nem enfraquecido. **Não verificado:** comportamento em Windows real, ou seja, as experiências E1–E5 e, nesta fase, a interface (proposta do Manage, nova checkbox e nota na "Password protection"), a entrega de `SERVICE_CONTROL_SESSIONCHANGE` pelo SCM e o `SystemEvents.SessionSwitch` do controlador.

| Item | Estado | Notas |
|---|---|---|
| P3.1 | Feito, com alargamento | `CreateDefaultConfig` liga `RequireAdminForChanges` nas instalações novas; o valor por omissão da propriedade continua `false`, para uma configuração lida do disco ou importada manter o que diz. As instalações existentes recebem uma proposta única no Manage, só num controlador elevado (o único que a pode aplicar), registada por utilizador em `ControllerSettings.RequireAdminOffered`. `NeedsElevation` deixa passar sem elevação o `LOCK` e as trocas de modo restritivas (Block all; Normal a partir do AutoLearn), e corre duas vezes: no pipe, para a recusa rápida, e no thread do serviço contra o modo atual, o que fecha a corrida em que um Normal restritivo à chegada deixa de o ser quando é aplicado. **Alargamento:** o controlador deixou de pedir a password para trocas restritivas (antes pedia-a de Normal para Block all, embora o serviço não a exigisse) e, sem elevação, avisa antes de pedir uma password que não serviria. **Não feito:** elevação por operação (um processo auxiliar elevado por alteração). Uma conta standard continua a usar "Elevar privilégios", que reinicia o controlador elevado com as credenciais de um administrador |
| P3.2 | Feito | `AutoLearnKeys`: uma chave por processo, ligada ao PID e à sessão que o kernel reporta para o pipe (`GetNamedPipeClientProcessId`/`SessionId`, nunca valores da mensagem); expira 10 min depois de emitida, ou seja, depois de a password ser dada, por mais que seja usada (revisão de 20/12, abaixo); é revogada no bloqueio, logoff ou desconexão da sessão (`SERVICE_ACCEPT_SESSIONCHANGE`, novo `OnSessionChange` no `ServiceBase`), no `LOCK` (só as da sessão de quem o pede), com nova password e no fim do AutoLearn. Comparação em tempo constante com `Pbkdf2.FixedTimeEquals` (passou a `internal`). Máximo de 8 chaves (evicção da emitida há mais tempo). As chaves começam por um carácter de controlo, para o serviço as distinguir de passwords sem as verificar como tal: uma chave caducada já não conta como password errada para o backoff. Isto corrige também um defeito anterior (a chave revogada por uma nova password contava como tentativa falhada). Nova opção `AutoLearnPasswordEveryAllow` (Manage > General > Password protection, desligada por omissão, custo explicado na tooltip): com ela ligada, a chave só serve para ler as perguntas e cada Allow pede a password. Sem elevação, `RequireAdminForChanges` impede que a chave seja emitida |
| P3.3 | Feito, com alargamento | O Manage pede a password antes de abrir, sempre (revisão de 20/12, abaixo), e pede-a outra vez no OK, só se a configuração do serviço mudou ou há password nova; verifica-a (`UNLOCK`) antes de fechar, por isso uma password errada mantém a janela e as edições, incluindo a password nova. As exceções aprendidas pelo AutoLearn com o Manage aberto entram também na linha de base, para não obrigarem a password por si só. As opções só do controlador (língua, tema, atalhos) dispensam a password. O controlador esquece a chave do AutoLearn no bloqueio e na desconexão da sessão (`SystemEvents.SessionSwitch`). Fica documentado que uma `string` .NET não se apaga: o objetivo é encurtar a vida do segredo. **Alargamento:** a nota da "Password protection" dizia que a password se remove deixando os campos vazios, o que deixou de ser verdade no P1.3. Passa a dizer que se muda mas não se remove e mostra o comprimento mínimo (18 línguas). A FAQ ainda citava os modos retirados no P2.1; corrigido |
| P3.4 | Adiado (D7) | Em 20/12/2026 o utilizador disse que ainda não criou o certificado de code signing e que se aguarda. Retoma-se quando existir. Sem certificado, o estado atual é o correto: o atualizador exige a assinatura ECDSA do `update.json` e, se o binário em execução estiver assinado, o mesmo editor no MSI |

**Revisão de 20/12/2026, a pedido do utilizador:**
- **Manage pede a password ao abrir.** Motivo do utilizador: sem ela, qualquer pessoa na sessão veria o que o StrongWall bloqueia. `mnuManage_Click` passa a começar por `BeginChange` (verifica a password com `UNLOCK`; sem password definida, propõe defini-la e não abre). Essa password serve só as propostas feitas ao abrir (atualização da base de dados pendente, `RequireAdminForChanges`) e é largada logo a seguir. O resto do P3.3 fica igual: o OK volta a pedir a password quando muda o serviço. Quem edita dá a password duas vezes; a alternativa, reutilizar no OK a da abertura, manteria a password em memória enquanto o Manage está aberto, que é o que o R-12.2 apontou. **Limite:** o bloqueio está no controlador. O serviço continua a devolver a configuração (`GET_SETTINGS`) e o registo da firewall (`READ_FW_LOG`, a vista "Show blocked" das Connections) a qualquer controlador sem password, porque são leituras (tipos abaixo de 2048).
- **Chave do AutoLearn com 10 minutos fixos.** `AutoLearnKeys.Lifetime` = 10 min desde a emissão; o uso deixou de a prolongar (saiu o `touch`, também do lote de perguntas entregue). Dar a password outra vez (renovação no AutoLearn, ou qualquer verificação com `UNLOCK` durante o AutoLearn, como abrir o Manage) emite uma chave nova e começa outros 10 minutos. Entrar no AutoLearn pede sempre a password, e sair revoga todas as chaves: isto já era assim e passa a estar coberto por teste.
- **P3.4 adiado** até existir certificado.
- **Verificação da revisão:** run 50632395667 (commit `a7aca85`, `workflow_dispatch`): Debug e Release compilam, **116 de 116 testes** passam nas duas (21 testes na Fase 3, mais 2 do que antes), e os MSI e o ZIP são gerados. Não verificado: o pedido da password ao abrir o Manage numa máquina real, e a renovação da chave aos 10 minutos com perguntas pendentes.

**Segunda revisão de 20/12/2026, a pedido do utilizador:**
- **Connections pede a password ao abrir**, sempre, porque mostra o que o StrongWall bloqueia (`AskPasswordToView`: verifica com `UNLOCK` e larga a password; sem password definida, abre). Desbloquear a partir dali continua a pedi-la. O mesmo limite do Manage: é um bloqueio do controlador, não do serviço.
- **O utilizador muda a própria password sem administrador**, com a atual, que o serviço verifica com a alteração (e que conta para o backoff), mesmo com `RequireAdminForChanges` ligado. A primeira password continua a exigir administrador: não há password atual que prove quem pede, e o primeiro programa a chegar podia escolhê-la. Novo `RequiresAdministrator(type, passwordSet)`, usado no pipe e no thread do serviço: parar o serviço, a janela de atualização manual e a primeira password. Risco aceite: um programa que saiba a password pode mudá-la e impedir o utilizador de gerir o StrongWall (recupera-se desinstalando como administrador), mas não abre nada.
- **`RequireAdminForChanges`: ligar é livre, desligar exige administrador** (`MayChangeRequireAdmin`). Ligar só aperta quem pode alterar a firewall; desligar alarga. Enquanto está ligada, o `NeedsElevation` já recusava qualquer outra alteração sem elevação. A proposta única no Manage passa a aparecer também num controlador sem elevação. Consequência a conhecer: numa máquina com várias contas standard, uma delas pode ligá-la e as outras passam a precisar de administrador para alterar.
- **Verificação:** run 50638843077 (commit `79da886`): Debug e Release compilam, **120 de 120 testes** passam nas duas, MSI e ZIP gerados. Não verificado em Windows real: o pedido da password ao abrir o Connections, a mudança de password num controlador sem elevação e a proposta da opção num controlador sem elevação.
- **Por decidir:** atualizações sem administrador. O MSI é `perMachine`, por isso o Windows exige administrador para o instalar; para um utilizador standard atualizar, é o serviço (SYSTEM) que tem de descarregar, verificar e correr o MSI. Proposta enviada ao utilizador.

**Terceira revisão de 20/12/2026, a pedido do utilizador:** primeira password sem administrador, tanto em instalações novas como em upgrades (acerto do utilizador a 21/12: não faz sentido pedir duas passwords seguidas; risco residual aceite: com `RequireAdminForChanges` desligado, um programa que a definisse primeiro poderia autorizar alterações até um reset), obrigatória no primeiro arranque (sem "Not now"; fechar fecha o tabuleiro). Reset por um administrador (`RESET_PASSPHRASE`, sem a password atual, mantém a configuração e limpa o backoff): ligação "Forgot the password?" na janela da password ou `StrongWall.exe reset-password`. Numa conta de administrador o UAC é, por omissão, um clique, por isso quem estiver ao teclado consegue fazer o reset, tal como já consegue desinstalar. As atualizações manuais continuam sem a password do StrongWall (decisão do utilizador). O ponto 3 (ações do tabuleiro ligadas ao processo e leituras protegidas no serviço) vai num PR à parte.

**Riscos que ficam:**
- Com `RequireAdminForChanges` ligado, o controlador elevado torna-se um alvo de maior valor: qualquer defeito nele corre elevado. É o custo previsto no P3.1.
- Numa conta standard, "Elevar privilégios" pede as credenciais de um administrador, e o controlador elevado corre como esse administrador, com as preferências dele. Não há elevação por operação.
- A chave fica ligada ao PID: um PID reutilizado por outro processo depois de o controlador terminar só serviria a quem tivesse também a chave, que vivia na memória do processo terminado.
- `LOCK` revoga as chaves da sessão de quem o pede: um programa na mesma sessão pode forçar o utilizador a introduzir de novo a password (negação de serviço, não abertura). Entre sessões deixou de ser possível.
- A nova checkbox é criada em tempo de execução, abaixo dos campos da password, com posições tiradas dos controlos existentes: a disposição em DPI alto e nas línguas com textos longos não foi vista.
- As traduções novas são minhas e precisam de revisão nativa.

## Fontes externas consultadas (19/12/2026)

- Fim de suporte do .NET 8 e 9 a 10/11/2026: [Microsoft .NET Blog](https://devblogs.microsoft.com/dotnet/dotnet-8-9-end-of-support/), [.NET Support Policy](https://dotnet.microsoft.com/platform/support/policy).
- `INetFwRule::IcmpTypesAndCodes` (lista separada por ponto e vírgula; separador tipo/código não definido): [get_IcmpTypesAndCodes](https://learn.microsoft.com/en-us/windows/win32/api/netfw/nf-netfw-inetfwrule-get_icmptypesandcodes); gramática `TYPE ":" CODE` em [MS-GPFAS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpfas/c3032c75-4a3a-43ab-ac85-b8e723697635). `LocalUserAuthorizedList` sem formato documentado: [put_LocalUserAuthorizedList](https://learn.microsoft.com/en-us/windows/win32/api/netfw/nf-netfw-inetfwrule3-put_localuserauthorizedlist).
- WiX v3 sem suporte da comunidade: [FireGiant, 2025-02-06](https://www.firegiant.com/blog/2025/2/6/wix-v3-and-wix-v4-are-no-longer-in-community-support/); pacote fixado: [wix 3.14.1 no nuget.org](https://www.nuget.org/packages/wix/3.14.1).
- `INetFwRules::Remove` (sem especificação para nomes duplicados): [INetFwRules interface (netfw.h)](https://learn.microsoft.com/en-us/windows/win32/api/netfw/nn-netfw-inetfwrules), [INetFwRules.Remove Method](https://learn.microsoft.com/en-us/previous-versions/visualstudio/visual-studio-2012/jj153760(v=vs.110)).

## 12. Ponto 3: ações do tabuleiro e leituras ligadas ao processo (21/12/2026)

PR à parte, sobre a Fase 3. Uma password verificada dá ao processo que a mostrou uma chave aleatória para um só fim (`CallerKeys`, `KeyPurpose`). O PID e a sessão vêm do kernel, não da mensagem; a chave nada vale para outro processo, e Lock, bloqueio da sessão ou password nova revogam-na.

- **Alterar.** Permitir por janela, processo ou executável, e desbloquear no Connections: a password vem primeiro (antes do hook do rato), a chave serve para uma única alteração em 2 minutos e devolve-se ao cancelar. O tabuleiro envia só as exceções escolhidas (`ADD_EXCEPTIONS`), que o serviço junta à configuração atual; recusa regras para todos os programas. Se a chave expirar enquanto o utilizador escolhe, a password é pedida outra vez sem perder a escolha.
- **Ler.** `GET_SETTINGS` sem chave deixa de dizer que programas e exceções especiais estão permitidos; o registo de tráfego bloqueado é recusado. O Manage e o Connections leem com uma chave de consulta (10 minutos no máximo, devolvida ao fechar). O AutoLearn lê com a sua chave, para comparar cada pedido com o que já está permitido.
- **Opções alteradas no tabuleiro** partem de uma cópia sem exceções: o serviço repõe as suas, por isso não as podem apagar nem alterar.

**Desvios do desenho combinado:** o serviço não volta a resolver o caminho a partir do PID, nem limita o desbloqueio no Connections às aplicações que registou. Quem conseguisse usar a chave estaria dentro do processo do StrongWall e podia indicar o PID do seu próprio programa, ou fazê-lo ligar-se para ficar registado, por isso não protegeria nada; e resolver mais tarde falharia quando o processo já tivesse terminado.

**Limites:** código injetado no processo do StrongWall usa as chaves dele (numa conta standard é possível; com o tabuleiro elevado, não a partir de um programa sem elevação). O estado público ainda inclui avisos com nomes: programas bloqueados por terem mudado e exceções especiais afetadas por uma base de dados pendente. Falta a E6: se uma conta standard lê as regras copiadas para a Windows Firewall.

### Segunda revisão (2026-12-22): R-01 a R-12 desta revisão

Os números são os da revisão de 22 de dezembro, não os da primeira. Implementados no PR #16:

- **R-01, pins.** Uma exceção é fixada ao ficheiro sempre que o programa está fora de Program Files e do Windows, ou quando outros podem escrever na pasta. Antes só contava se um utilizador normal podia escrever no momento de permitir, o que deixava de fora programas removidos cujo lugar outro podia tomar.
- **R-02, Gerir.** Cada configuração tem uma revisão que acompanha a cópia. O serviço recusa uma cópia que não seja da revisão atual. O modo de arranque passa a ser só do serviço, e expirar uma exceção temporária não invalida a cópia aberta.
- **R-03, ficheiro ilegível.** Cada gravação chega ao disco antes de substituir o ficheiro anterior, há uma segunda cópia, e o tabuleiro avisa quando foi usada ou quando se voltou às definições iniciais.
- **R-04, atualização.** A versão antiga é removida dentro da transação do Windows Installer, por isso uma falha repõe-na. O serviço também volta quando uma remoção é cancelada, mas só em versões que já tenham este código (não na 1.0.0).
- **R-05, gravação falhada.** A alteração só entra em vigor depois de gravada. "Bloquear tudo" é a exceção: bloqueia primeiro e avisa se não ficou gravado.
- **R-06, ecrã desligado.** Os endereços de cada exceção são cruzados com a rede local; nunca aumentam.

**Mantido de propósito:** uma instalação nova continua a apagar as definições antigas (`RemoveAppDataDir`), como o FAQ diz. Com o R-04, uma atualização cancelada já não passa por aí, porque a versão antiga continua instalada.

- **R-07, atualizações lentas.** A verificação automática descarrega em segundo plano e só a instalação passa pela thread do serviço, que continua a responder. O tabuleiro só repete um pedido que não chegou ao serviço ou que apenas lê. Um serviço que não responde deixou de ser tomado por "sem password".
- **R-08, auditoria.** O valor que a aprendizagem altera fica guardado em disco enquanto durar, e é reposto no arranque seguinte ou na desinstalação.
- **R-09, alertas.** Nenhum alerta da aprendizagem abre enquanto houver um pedido de password no ecrã, venha ele de onde vier.
- **R-10, sem uso.** Removidos o código, os dois textos e 17 imagens. Os 10 ficheiros de `icon-src` ficam: são os originais do ícone atual.
- **R-11, duplicados.** Uma só função para o SHA-256 (com a partilha do ficheiro explícita: os ficheiros da StrongWall não podem estar abertos para escrita, os programas dos outros sim), uma só para a pasta dos perfis, que já não desiste se o Windows não responder, e uma só cópia dos `SafeHandles` comuns.
- **R-12, comentários e dependências.** Comentários corrigidos. Cada projeto tem um `packages.lock.json`, e a CI e o `build.ps1` recusam pacotes diferentes dos fixados. O Dependabot atualiza estes ficheiros desde setembro de 2024 ([dependabot-core#1303](https://github.com/dependabot/dependabot-core/issues/1303)); se um PR dele falhar no restore, corre-se `dotnet restore StrongWall.sln` e junta-se o resultado.
