# Testes na VM

O bloco A decide se um instalador serve: qualquer falha é para corrigir antes de integrar ou publicar. O bloco B recolhe factos e não bloqueia.

## Estado

**O bloco A está automatizado e passou por inteiro** em 2026-12-24, numa só run ([51631043966](https://github.com/njardim/Eclusa-Firewall-Windows/actions/runs/51631043966)), com o instalador `Eclusa-1.3.0-VS2026-20261224-b2fb9ef-Packages` ([run 51630378394](https://github.com/njardim/Eclusa-Firewall-Windows/actions/runs/51630378394)). O A35 falha com a 1.2.1, como deve ([51620261468](https://github.com/njardim/Eclusa-Firewall-Windows/actions/runs/51620261468)); o A33, o A34 e o B5 falham com a 1.2.0 ([51479204576](https://github.com/njardim/Eclusa-Firewall-Windows/actions/runs/51479204576) e [51481357893](https://github.com/njardim/Eclusa-Firewall-Windows/actions/runs/51481357893)). Do bloco B só o B5 está automatizado, a 100% e a 150%, e passou; o resto ninguém o correu ainda. Os passos abaixo já descrevem o tabuleiro que arranca sem elevação e pede o UAC a cada alteração que precisa de um administrador; essa versão ainda não correu na VM.

- **Onde corre:** no workflow "VM tests (Windows 11)", numa máquina virtual que é deitada fora no fim. Cada teste está em `Eclusa.VmTests/tests.py` com o mesmo número desta lista. Usa a aplicação com rato e teclado, incluindo o UAC e os reinícios, e confirma se os programas têm ou não rede.
- **O que fica:** o resultado de cada teste e imagens do ecrã, nos artefactos da run.
- **Repetir com outro instalador:** mudar a linha `new` de `INSTALLERS` em `.github/workflows/vm-tests.yml`. Corre só à mão, em "Run workflow", onde se pode escolher um ramo, só alguns testes, e a versão anterior em vez da nova, para confirmar que um teste novo falha sem a correção. Os instaladores guardados pelo GitHub expiram em março de 2027.
- **Diferença para a lista:** no A20 o serviço é terminado com `Stop-Process` e não pelo Gestor de Tarefas.
- **O que não cobre:** só Windows 11 x64 24H2 em inglês, com rede virtual. Ficam por testar os instaladores x86 e ARM64, o Windows 10, Wi-Fi, VPN, suspensão e programas do dia a dia.
- **Primeira run depois de mudar a imagem do Windows:** demora mais uma hora. O Windows 11 acabado de instalar fica em "Não incomodar" na primeira hora e cala os avisos que os testes procuram, por isso a run espera.
- **O Windows da máquina virtual às vezes para:** um processador fica preso em código do núcleo do Windows, onde a Eclusa não corre, e o teste em curso falha com "Windows stopped responding". Aconteceu em testes e versões diferentes. O teste recomeça uma vez a partir do snapshot; se voltar a parar, repetir a run.
- **Licença:** a máquina virtual usa a edição de avaliação do Windows 11 Enterprise, e a instalação automática aceita os termos da Microsoft.

As instruções que se seguem servem para fazer os testes à mão.

## Preparação

- Windows 11 x64 com duas contas: uma de administrador e uma normal. Faça um snapshot antes de instalar.
- Instalador: em Actions, a execução mais recente de "Build & Package Eclusa Firewall (Windows)", artefacto `Eclusa-<versão>-...-Packages`. Não está assinado, por isso o SmartScreen avisa.
- Um programa que aceite ligações, para o teste A13 (por exemplo `iperf3 -s`), e outro computador na mesma rede.
- Use as contas de teste e uma password só para isto.

## A. Bloqueiam

Os testes A23 a A29 foram acrescentados com as correções da segunda revisão, A30 a A32 com os defeitos que a VM mostrou, A33 e A34 com as correções da 1.2.1, A35 com as da 1.3.0, A36 a A39 com as da terceira revisão, A40 quando o tabuleiro deixou de arrancar elevado (o A39 mudou então de assunto), e A41 a A43 com as correções dos achados N-1 a N-8; os outros mantêm o número.

**Primeiro arranque e bloqueio por omissão**

- [x] **A1.** Instalar com a conta de administrador. O tabuleiro abre e pede para definir a password, sem UAC e sem "Agora não". Corre um só tabuleiro, embora, nos primeiros 5 minutos depois de o Windows arrancar, o instalador e o serviço acabado de arrancar abram cada um o seu.
- [x] **A2.** Fechar essa janela: aparece a explicação. Fechá-la também: o tabuleiro fecha e `curl.exe https://example.com` continua a falhar. Abrir de novo a Eclusa: volta a pedir a password.
- [x] **A3.** Uma password com menos de 10 caracteres é recusada; uma com 10 ou mais é aceite.
- [x] **A4.** Reiniciar. `ipconfig` mostra um endereço válido, nenhum programa sem permissão tem rede, e o `Eclusa.exe` da sessão corre sem elevação (no Gestor de Tarefas, em Detalhes, a coluna "Elevado" diz "Não").

**Desbloquear**

Numa instalação nova, "Exigir administrador para alterações" vem ligada. O tabuleiro corre sempre sem elevação, também na conta de administrador, por isso cada alteração que precisa de um administrador abre primeiro o UAC, antes da password: Gerir, "Desbloquear por..." (no menu ou com as teclas de atalho), desbloquear em "Mostrar ligações", voltar a "Proteção normal" a partir de "Bloquear tudo", ligar a aprendizagem, "Ativar listas de bloqueio" e o aviso da aprendizagem que pede um administrador. Aceite-o: o tabuleiro fecha, abre-se outro elevado, e esse começa o que foi pedido, com a password como antes. Recusado, nada muda e o tabuleiro avisa que é preciso um administrador; o Gerir abre na mesma, sem elevação, só para ver, mudar a própria password e as opções do tabuleiro. O tabuleiro elevado fica enquanto tiver alguma coisa aberta; um minuto depois de não ter nada aberto dá lugar a outro sem elevação, e até lá as alterações seguintes não voltam a pedir o UAC. "Bloquear tudo", sair da aprendizagem, bloquear a Eclusa, abrir "Mostrar ligações" e mudar a própria password nunca o pedem. No fim, desligue a opção e repita A5 a A7 sem elevação, como numa instalação antiga: aí nada pede o UAC.

- [x] **A5.** Por executável: a password é pedida antes de escolher o ficheiro. Depois, só esse programa tem rede.
- [x] **A6.** Por processo: igual, com um programa já aberto.
- [x] **A7.** Por janela: a password vem antes de poder clicar na janela. Escolher a opção outra vez cancela, e nada muda.
- [x] **A8.** Recusar o UAC em cada um dos três, e com Ctrl+Shift+P: não pede a password, não abre nada, o tabuleiro avisa que é preciso um administrador e continua sem elevação. Depois, cancelar a password, ou a escolha, em cada um dos três: nenhuma exceção nova em Gerir.
- [x] **A9.** Deixar a janela de escolha aberta mais de 2 minutos e só depois escolher: a password é pedida outra vez e a escolha não se perde.

**Gerir e Mostrar ligações**

- [x] **A10.** Gerir abre o UAC antes de pedir a password. Recusá-lo: a password é pedida na mesma, e Gerir abre sem elevação e mostra todas as exceções criadas em A5 a A7. Aceitá-lo: Gerir abre no tabuleiro elevado e mostra as mesmas.
- [x] **A11.** Mudar uma exceção e carregar em OK com a password errada: as alterações continuam na janela. Com a certa, ficam gravadas.
- [x] **A12.** Recusar o UAC em "Ativar listas de bloqueio": a opção não muda. Ligá-la e desligá-la no tabuleiro e voltar a Gerir: **todas as exceções continuam lá**. É o teste mais importante.
- [x] **A23.** Com o Gerir aberto: "Permitir por..." (menu e teclas de atalho) só faz piscar o Gerir. Escolher "Bloquear tudo", mudar uma opção no Gerir e carregar em OK. Reiniciar a VM: continua em "Bloquear tudo", também depois de recusar o UAC ao voltar a "Proteção normal", e a opção ficou gravada.
- [x] **A24.** Permitir um programa sem assinatura em `C:\ProgramData\Teste\` (por exemplo uma cópia de um programa seu). Apagar a pasta e, na conta normal, criá-la de novo com outro programa com o mesmo nome: esse programa **não tem rede** e o tabuleiro avisa que o ficheiro mudou.
- [x] **A13.** Aprendizagem automática: recusado o UAC, não liga e o tabuleiro explica porquê; aceite, pede a password ao ligar. Um programa novo gera um pedido, e Permitir dá rede só a esse. Um programa já permitido que passe a aceitar ligações gera um pedido de entrada, e Permitir funciona a partir do outro computador.
- [x] **A14.** Ao fim de 10 minutos, e também depois de bloquear a sessão (Win+L), o pedido seguinte volta a exigir a password (e antes o UAC, se o tabuleiro elevado já tiver dado lugar a um sem elevação). Desligar e voltar a ligar a aprendizagem também.
- [x] **A28.** Em Gerir, no grupo AutoLearn, ligar 'Pedir a palavra-passe em cada "Permitir"'. Com a aprendizagem ligada, abrir dois programas sem permissão de seguida e carregar em Permitir no primeiro alerta. Deixar o pedido da password aberto 10 segundos: **nenhum alerta aparece por cima**. O segundo alerta só vem depois de responder.
- [x] **A30.** Com um alerta da aprendizagem aberto e a password a ser precisa outra vez, clicar no aviso do tabuleiro: o pedido da password abre à frente do alerta e **recebe logo o que se escreve**. O mesmo ao carregar em Permitir com uma notificação do Windows no ecrã.
- [x] **A32.** Com o aviso da aprendizagem no ecrã, abrir outro programa sem permissão e só depois clicar no aviso: o pedido da password abre.
- [x] **A15.** Mostrar ligações pede a password, sem UAC, e mostra o tráfego bloqueado. Com "Mostrar portas abertas", os serviços do Windows que escutam (`lsass.exe`, `wininit.exe`, `services.exe`) aparecem pelo nome. Desbloquear a partir dali abre o UAC e a janela fecha; o tabuleiro elevado abre-a outra vez, com a password, e aí escolhe-se outra vez o programa. "Abrir pasta" nesse programa abre a pasta dele no Explorador, sem o executar nem a mais nada; desbloquear volta a pedir a password. Atualizar ao fim de 10 minutos pede-a outra vez; cancelar fecha a janela.

**Password e administrador**

- [x] **A16.** Em Gerir, recusar o UAC; no pedido da password, "Esqueceu a palavra-passe?" abre o UAC. Recusar não muda nada. Aceitar permite definir outra: a antiga deixa de servir e as exceções mantêm-se.
- [x] **A17.** Em Gerir aberto sem elevação (recusando o UAC), mudar a password para uma bem comprida pede a atual e não pede administrador, e o tabuleiro continua sem elevação. A nova abre o Gerir.
- [x] **A18.** Na conta normal, com "Exigir administrador para alterações" ligada: desbloquear abre o UAC, que pede as credenciais de um administrador; recusá-lo não muda nada e o tabuleiro explica porquê. "Bloquear tudo" funciona sem UAC. "Elevar privilégios", com as credenciais da conta de administrador, permite voltar a "Proteção normal" e desbloquear. Um minuto depois de não ter nada aberto, o tabuleiro volta a ser o da conta normal, sem elevação; desbloquear pede outra vez o UAC e as credenciais, e funciona.
- [x] **A19.** Ligar a opção de administrador basta com a password. Ligada, recusar o UAC ao abrir o Gerir e desligá-la ali é recusado; aceitar o UAC e desligá-la funciona.
- [ ] **A40.** Abrir o Gerir aceitando o UAC e deixá-lo aberto mais de um minuto: o `Eclusa.exe` elevado continua. Fechá-lo: Ctrl+Shift+E pede a password sem UAC; cancelar. Sem mexer em mais nada da Eclusa, em menos de minuto e meio o `Eclusa.exe` elevado sai e volta um sem elevação, da mesma conta, sem UAC. Ctrl+Shift+E abre outra vez o UAC; recusá-lo dá o aviso de que é preciso um administrador. Um minuto depois continua a haver um só tabuleiro, o registo do serviço não fala da passagem, e na área de notificação (com a seta aberta, sem passar o rato por cima) há um só ícone da Eclusa.
- [ ] **A41.** Palavras-passe erradas sem elevação não travam a password dada na Eclusa elevada. Com "Exigir administrador para alterações" ligada, escolher "Bloquear tudo". No tabuleiro sem elevação, "Mostrar ligações" com uma password errada, onze vezes, cada uma assim que o serviço volta a verificar (a partir da quinta, a espera duplica a partir de 2 s; à 11.ª fica em 128 s). A primeira diz que a password está errada. Com a password certa, ainda na espera, "Mostrar ligações" é recusado com um aviso que diz quanto falta e que só a Eclusa elevada a verifica agora, e não que a password está errada. Ainda na espera, "Normal" com o UAC e a password certa no tabuleiro elevado: a rede volta. O registo do serviço nomeia em cada recusa o processo, o `Eclusa.exe`, a sessão e "without elevation", e conta 11 tentativas seguidas sem elevação. Depois, desligar a opção, voltar a "Bloquear tudo" e a um tabuleiro sem elevação, e dar mais uma password errada quando a espera acabar: "Normal" com a password certa é recusado, e o tabuleiro oferece logo o UAC; aceite, a password no tabuleiro elevado volta a dar rede.

**Falha, atualização e remoção**

- [x] **A20.** Terminar o processo do serviço no Gestor de Tarefas: a rede continua bloqueada, o serviço volta sozinho e os programas permitidos funcionam. Em PowerShell, `Get-NetFirewallProfile | Select Name, Enabled, DefaultInboundAction, DefaultOutboundAction` mostra `True`, `Block` e `Block` nos três perfis.
- [x] **A21.** Atualizar e reinstalar, cada um a partir do snapshot limpo, com a password definida e exceções criadas antes.
  - **a)** Da versão anterior para a nova: a rede **não abre** durante a instalação, a password e as exceções mantêm-se, e "Aplicações instaladas" mostra uma só Eclusa Firewall, com a versão nova.
  - **b)** Exportar as definições em Gerir, desinstalar, instalar outra vez, definir a password e importar o ficheiro: as exceções funcionam, são as mesmas de antes, e nada mais tem rede. Entre desinstalar e instalar, o computador fica sem firewall de saída.
- [x] **A25.** Atualização cancelada. Partir da versão anterior, com password e duas exceções, abrir o instalador novo e carregar em Cancelar enquanto a barra avança (se acabar antes, repor o snapshot e repetir). "Aplicações instaladas" continua a mostrar a versão anterior, a rede continua bloqueada e o serviço volta sozinho a correr; a password e as exceções mantêm-se. Repetir a atualização até ao fim: também se mantêm.
- [x] **A26.** Desinstalação cancelada. Desinstalar, responder Sim e carregar logo em Cancelar. A Eclusa continua instalada e, passados uns segundos e **sem abrir nada**, `Get-Service Eclusa` mostra `Running`. É este código que protege a próxima atualização.
- [x] **A27.** Definições ilegíveis. Com duas exceções criadas, em PowerShell como administrador: `Stop-Process -Name Eclusa -Force`, e logo a seguir `Set-Content C:\ProgramData\Eclusa\config 'x'`. Quando o serviço voltar, abrir a Eclusa: avisa que usou a cópia, e as duas exceções estão no Gerir.
- [x] **A31.** Reiniciar várias vezes: o ícone do tabuleiro aparece sempre, e o tabuleiro corre sem elevação. (À parte, 330 reinícios em seis máquinas sem falhar: [run 51390242101](https://github.com/njardim/Eclusa-Firewall-Windows/actions/runs/51390242101).)
- [x] **A33.** Reiniciar e, mal o ícone do tabuleiro apareça, terminar o `Eclusa.exe` da sua sessão no Gestor de Tarefas: cerca de um minuto depois do início de sessão, o ícone volta sozinho, sem elevação. Depois, fechá-lo no menu ("Quit"): fica fechado.
- [ ] **A36.** Como a conta de administrador, sem elevação: em `HKCU\Environment`, criar `COR_ENABLE_PROFILING` com `1` e `COR_PROFILER` com um GUID inventado, que o .NET tenta carregar em cada programa da pessoa. Criar os mesmos dois valores, com outro GUID, em `HKCU\Software\Microsoft\.NETFramework`, onde o .NET procura o que não encontra nas variáveis. Reiniciar: o tabuleiro corre sem elevação e, durante mais de um minuto, não aparece nenhum `Eclusa.exe` elevado na sessão nem o UAC. Como em qualquer programa da pessoa, o registo de aplicações do Windows tem um erro ".NET Runtime" com o número do processo do tabuleiro. No Agendador de Tarefas não há nenhuma tarefa da Eclusa. (O tabuleiro elevado com o UAC para uma alteração recebe as mesmas variáveis, porque o Windows as tira do perfil da pessoa: é um risco aceite, que só existe com o consentimento dela. O teste regista-o sem o verificar.)
- [x] **A34.** Com a aprendizagem ligada, bloquear e desbloquear o Windows e abrir um programa sem permissão: aparece o aviso de que a password é precisa outra vez. Ignorá-lo: o tabuleiro elevado já não tem nada aberto e, cerca de um minuto depois, dá lugar a um sem elevação, que avisa logo que a decisão precisa de um administrador. Ignorar também esse e continuar a usar o computador: o aviso volta ao fim de 10 minutos, sem ser preciso outro programa. Clicar nele abre o UAC e, aceite, a password; depois aparece o pedido da aprendizagem.
- [x] **A35.** Escolher "Bloquear tudo", reiniciar, esperar três minutos e voltar a "Normal" (UAC e password): um programa permitido volta a ter rede em menos de 45 segundos, contados da password. (O Windows desiste de pedir um endereço de rede ao fim de cerca de dois minutos bloqueado, e depois só volta a tentar passados alguns minutos; a Eclusa pede-o logo.)
- [x] **A29.** Auditoria do Windows depois de uma falha. Em PowerShell como administrador, ver o valor de `auditpol /get /subcategory:"{0CCE9226-69AE-11D9-BED3-505054503030}"`. Ligar a aprendizagem: o valor passa a incluir falhas. `Stop-Process -Name Eclusa -Force`, esperar que o serviço volte e repetir o comando: o valor é o inicial.
- [ ] **A38.** Como administrador, `sc.exe config Eclusa start= disabled` e terminar o processo do serviço: em menos de minuto e meio, e sem abrir o menu, o ícone fica cinzento e diz "Desconhecido". A rede continua bloqueada. Repor `start= auto` e iniciar o serviço: o ícone volta a "Normal" em menos de um minuto.
- [ ] **A39.** Como a conta de administrador, sem elevação: em `HKCU\Software\Classes`, associar `.rtf` a um programa de teste, como qualquer programa da pessoa pode fazer. Abrir `C:\Program Files\Eclusa\License.rtf` a partir de um PowerShell elevado: o programa de teste abre **elevado** (é assim que o fodhelper.exe servia para contornar o UAC). Abrir o Gerir aceitando o UAC e, em Manutenção, clicar em "Licença": o programa de teste abre **sem elevação**, porque o tabuleiro elevado pede ao serviço que o abra como a pessoa. O mesmo para páginas web: associar também `https` (e o ProgId que a escolha da pessoa indica para `https`) ao programa de teste; abrir a página do projeto a partir do PowerShell elevado abre-o **elevado**, e clicar no endereço do projeto no Gerir elevado abre-o **sem elevação** (um `Eclusa.exe open-web-page` que o serviço arranca como a pessoa). No fim, apagar o que se acrescentou em `HKCU\Software\Classes` para `https`.
- [ ] **A37.** `msiexec /i <instalador> INSTALLDIR=C:\Eclusa` é recusado e não instala nada; o assistente não pergunta a pasta.
- [ ] **A42.** Importar definições. Exportar as definições em Gerir e acrescentar à mão, no ficheiro, duas exceções sem restrições: uma para o `delta.exe`, e uma de pacote (`"SubjectType": 4`) sem SID, que as versões anteriores instalavam como permissão para todos os programas. Importar em Gerir: antes de substituir as definições, a Eclusa diz o que o ficheiro permite (o `delta.exe`) e que ignora a exceção que não indica nenhum programa. "Não" deixa tudo como estava. Importar outra vez e responder "Sim", e Aplicar: o `delta.exe` tem rede, o `curl.exe` e o `epsilon.exe` continuam bloqueados, Gerir não lista a exceção de pacote, e o registo do serviço diz que a ignorou. Com o instalador anterior não há pergunta e o `curl.exe` passa a ter rede.
- [ ] **A43.** A ligação da Eclusa às atualizações. Em PowerShell como administrador, ligar a auditoria das ligações do WFP (`auditpol /set /subcategory:"{0CCE9226-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable`). Com "Procurar atualizações automaticamente" ligada (vem assim): a regra de saída da Eclusa para o `Eclusa.exe` só deixa passar o serviço (em `Get-NetFirewallRule -Group Eclusa | Get-NetFirewallSecurityFilter`, `LocalUser` é `D:(A;;CC;;;SY)`), o filtro do WFP também (`netsh wfp show filters`, condição `FWPM_CONDITION_ALE_USER_ID`), e o registo do serviço não diz que o Windows Firewall a recusou. Terminar o processo do serviço: quando ele volta, a procura de atualizações que faz nos minutos seguintes chega ao GitHub (eventos 5156, e nenhum 5157, do `Eclusa.exe` do serviço para a porta 443). Depois, num PowerShell elevado, `Eclusa.exe update`: o registo do serviço diz que a ligação abriu, com o número do processo e da sessão; a regra e o filtro passam a pedir `BA` (administradores); e a ligação desse `Eclusa.exe` à porta 443 passa (5156, nenhum 5157), mesmo que a janela diga que não conseguiu procurar atualizações, porque ainda não há nenhuma versão publicada. Dez minutos depois, a regra volta a `SY`.
- [x] **A22.** Desinstalar pede administrador. Depois, a rede volta ao normal e `Get-NetFirewallRule | Where-Object Group -eq 'Eclusa'` não devolve nada.

Para ver se a rede abre no A21, deixe isto a correr em PowerShell durante a instalação. Cada linha deve mostrar um código diferente de 0; um 0 quer dizer que o `curl.exe`, que não tem permissão, chegou à Internet:

```powershell
while ($true) { curl.exe -s -o NUL -m 2 https://example.com; "$(Get-Date -Format T) $LASTEXITCODE"; Start-Sleep -Milliseconds 500 }
```

## B. Recolhem factos, não bloqueiam

- [ ] **B1 (E6).** Na conta normal: `reg query "HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules" /f Eclusa`. Se mostrar regras com caminhos de programas, a lista do que é permitido lê-se por aí sem password.
- [ ] **B2 (E1).** Em PowerShell como administrador, ver se remover por nome apaga uma ou as duas regras:

```powershell
$fw = New-Object -ComObject HNetCfg.FwPolicy2
1..2 | ForEach-Object { $r = New-Object -ComObject HNetCfg.FWRule; $r.Name = 'EclusaTest'; $r.Enabled = $false; $fw.Rules.Add($r) }
$fw.Rules.Remove('EclusaTest')
@($fw.Rules | Where-Object Name -eq 'EclusaTest').Count
$fw.Rules.Remove('EclusaTest')
```

- [ ] **B3 (E3).** Com DNS manual e, se possível, uma VPN ativa: os nomes resolvem, e não há avisos sobre a Windows Firewall no tabuleiro nem no registo.
- [ ] **B4 (E5).** Com o servidor DHCP noutra sub-rede (relay): a VM obtém endereço depois de reiniciar.
- [ ] **B5.** Ecrã a 150% e 200%: textos e botões inteiros na janela da password, em Gerir e nos pedidos da aprendizagem automática. Automatizado a 100% (tema claro) e a 150% (tema escuro), e passou; falta 200%.
- [ ] **B6 (E2).** Só com um programa de teste próprio: um processo sem elevação não consegue ler a memória do tabuleiro elevado para uma alteração nem as teclas escritas nele. O tabuleiro sem elevação corre com os mesmos direitos que os outros programas da pessoa.

O E4 já está respondido: a suite passa no CI com o `System.Text.Json` 10.

## Se algo falhar

Anote o número do teste, o que aconteceu e a hora, e junte as linhas dessa hora de `C:\ProgramData\Eclusa\logs\service.log`. O registo contém caminhos de programas, por isso reveja-o antes de o partilhar.
