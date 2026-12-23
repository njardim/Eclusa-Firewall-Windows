# Testes na VM antes de integrar os PRs #14, #15 e #16

O #16 inclui o código dos três PRs, por isso basta testar o instalador dele. O bloco A decide a integração: qualquer falha é para corrigir antes. O bloco B recolhe factos e não bloqueia.

## Estado

**O bloco A está automatizado e passou por inteiro (32 de 32)** em 2026-12-23, com o instalador `StrongWall-1.1.0-VS2026-20261223-3375ba0-Packages`: [run 51421539891](https://github.com/njardim/StrongWall/actions/runs/51421539891). Do bloco B só o B5 está automatizado, a 100% e a 150%, e passou; o resto ninguém o correu ainda.

- **Onde corre:** no workflow "VM tests (Windows 11)", numa máquina virtual que é deitada fora no fim. Cada teste está em `StrongWall.VmTests/tests.py` com o mesmo número desta lista. Usa a aplicação com rato e teclado, incluindo o UAC e os reinícios, e confirma se os programas têm ou não rede.
- **O que fica:** o resultado de cada teste e imagens do ecrã, nos artefactos da run.
- **Repetir com outro instalador:** mudar a linha `new` de `INSTALLERS` em `.github/workflows/vm-tests.yml`. Corre a cada envio para o ramo do #16 que mexa nos testes; depois da integração, só à mão, em "Run workflow". Os instaladores guardados pelo GitHub expiram em março de 2027.
- **Diferença para a lista:** no A20 o serviço é terminado com `Stop-Process` e não pelo Gestor de Tarefas.
- **O que não cobre:** só Windows 11 x64 24H2 em inglês, com rede virtual. Ficam por testar os instaladores x86 e ARM64, o Windows 10, Wi-Fi, VPN, suspensão e programas do dia a dia.
- **Licença:** a máquina virtual usa a edição de avaliação do Windows 11 Enterprise, e a instalação automática aceita os termos da Microsoft.

As instruções que se seguem servem para fazer os testes à mão.

## Preparação

- Windows 11 x64 com duas contas: uma de administrador e uma normal. Faça um snapshot antes de instalar.
- Instalador: em Actions, a execução mais recente de "Build & Package StrongWall (Windows)" no ramo `claude/phase3b-bound-actions`, artefacto `StrongWall-1.1.0-...-Packages`. Não está assinado, por isso o SmartScreen avisa.
- Um programa que aceite ligações, para o teste A13 (por exemplo `iperf3 -s`), e outro computador na mesma rede.
- Use as contas de teste e uma password só para isto.

## A. Bloqueiam a integração

Os testes A23 a A29 foram acrescentados com as correções da segunda revisão, e A30 a A32 com os defeitos que a VM mostrou; os outros mantêm o número.

**Primeiro arranque e bloqueio por omissão**

- [x] **A1.** Instalar com a conta de administrador. O tabuleiro abre e pede para definir a password, sem UAC e sem "Agora não".
- [x] **A2.** Fechar essa janela: aparece a explicação. Fechá-la também: o tabuleiro fecha e `curl.exe https://example.com` continua a falhar. Abrir de novo o StrongWall: volta a pedir a password.
- [x] **A3.** Uma password com menos de 10 caracteres é recusada; uma com 10 ou mais é aceite.
- [x] **A4.** Reiniciar. `ipconfig` mostra um endereço válido, e nenhum programa sem permissão tem rede.

**Desbloquear**

Numa instalação nova, "Exigir administrador para alterações" vem ligada, por isso A5 a A17 fazem-se com o tabuleiro elevado. Na conta de administrador já arranca assim depois do reinício do A4; se não, use "Elevar privilégios". No fim, desligue a opção e repita A5 a A7 sem elevação, como numa instalação antiga.

- [x] **A5.** Por executável: a password é pedida antes de escolher o ficheiro. Depois, só esse programa tem rede.
- [x] **A6.** Por processo: igual, com um programa já aberto.
- [x] **A7.** Por janela: a password vem antes de poder clicar na janela. Escolher a opção outra vez cancela, e nada muda.
- [x] **A8.** Cancelar a password, ou a escolha, em cada um dos três: nenhuma exceção nova em Gerir.
- [x] **A9.** Deixar a janela de escolha aberta mais de 2 minutos e só depois escolher: a password é pedida outra vez e a escolha não se perde.

**Gerir e Mostrar ligações**

- [x] **A10.** Gerir pede a password ao abrir e mostra todas as exceções criadas em A5 a A7.
- [x] **A11.** Mudar uma exceção e carregar em OK com a password errada: as alterações continuam na janela. Com a certa, ficam gravadas.
- [x] **A12.** Ligar e desligar "Ativar listas de bloqueio" no tabuleiro e voltar a Gerir: **todas as exceções continuam lá**. É o teste mais importante do #16.
- [x] **A23.** Com o Gerir aberto: "Permitir por..." (menu e teclas de atalho) só faz piscar o Gerir. Escolher "Bloquear tudo", mudar uma opção no Gerir e carregar em OK. Reiniciar a VM: continua em "Bloquear tudo" e a opção ficou gravada.
- [x] **A24.** Permitir um programa sem assinatura em `C:\ProgramData\Teste\` (por exemplo uma cópia de um programa seu). Apagar a pasta e, na conta normal, criá-la de novo com outro programa com o mesmo nome: esse programa **não tem rede** e o tabuleiro avisa que o ficheiro mudou.
- [x] **A13.** Aprendizagem automática: pede a password ao ligar. Um programa novo gera um pedido, e Permitir dá rede só a esse. Um programa já permitido que passe a aceitar ligações gera um pedido de entrada, e Permitir funciona a partir do outro computador.
- [x] **A14.** Ao fim de 10 minutos, e também depois de bloquear a sessão (Win+L), o pedido seguinte volta a exigir a password. Desligar e voltar a ligar a aprendizagem também.
- [x] **A28.** Em Gerir, ligar 'AutoLearn: pedir a palavra-passe em cada "Permitir"'. Com a aprendizagem ligada, abrir dois programas sem permissão de seguida e carregar em Permitir no primeiro alerta. Deixar o pedido da password aberto 10 segundos: **nenhum alerta aparece por cima**. O segundo alerta só vem depois de responder.
- [x] **A30.** Com um alerta da aprendizagem aberto e a password a ser precisa outra vez, clicar no aviso do tabuleiro: o pedido da password abre à frente do alerta e **recebe logo o que se escreve**. O mesmo ao carregar em Permitir com uma notificação do Windows no ecrã.
- [x] **A32.** Com o aviso da aprendizagem no ecrã, abrir outro programa sem permissão e só depois clicar no aviso: o pedido da password abre.
- [x] **A15.** Mostrar ligações pede a password, mostra o tráfego bloqueado, e desbloquear a partir dali volta a pedi-la. Atualizar ao fim de 10 minutos pede-a outra vez; cancelar fecha a janela.

**Password e administrador**

- [x] **A16.** "Esqueceu a palavra-passe?" abre o UAC. Recusar não muda nada. Aceitar permite definir outra: a antiga deixa de servir e as exceções mantêm-se.
- [x] **A17.** Mudar a password em Gerir pede a atual e não pede administrador.
- [x] **A18.** Na conta normal, com "Exigir administrador para alterações" ligada: desbloquear é recusado com uma explicação, "Bloquear tudo" funciona, e "Elevar privilégios" permite alterar.
- [x] **A19.** Ligar a opção de administrador basta com a password; desligá-la sem elevação é recusado.

**Falha, atualização e remoção**

- [x] **A20.** Terminar o processo do serviço no Gestor de Tarefas: a rede continua bloqueada, o serviço volta sozinho e os programas permitidos funcionam. Em PowerShell, `Get-NetFirewallProfile | Select Name, Enabled, DefaultInboundAction, DefaultOutboundAction` mostra `True`, `Block` e `Block` nos três perfis.
- [x] **A21.** Atualizar a partir do snapshot limpo, duas vezes, cada uma com a password definida e duas exceções criadas antes. Nas duas, a password e as exceções mantêm-se e "Aplicações instaladas" mostra um só StrongWall, 1.1.0.
  - **a)** De [1.0.0 com o código dos três PRs](https://github.com/njardim/StrongWall/actions/runs/50938112172) para 1.1.0: a rede **não abre** durante a instalação.
  - **b)** De [1.0.0 do `main`](https://github.com/njardim/StrongWall/actions/runs/50419304368) para 1.1.0: a rede pode abrir enquanto a versão antiga é removida, porque quem a remove é o código antigo, que pergunta "Did you initiate the uninstall/update of StrongWall?" (responder Sim). É um limite conhecido; no fim tem de estar bloqueada.
- [x] **A25.** Atualização cancelada. Partir do 1.0.0 do A21 a), com password e duas exceções, abrir o instalador 1.1.0 e carregar em Cancelar enquanto a barra avança (se acabar antes, repor o snapshot e repetir). "Aplicações instaladas" continua a mostrar o StrongWall 1.0.0 e a rede continua bloqueada. Abrir o StrongWall como administrador repõe o serviço (o 1.0.0 ainda não o faz sozinho); a password e as exceções mantêm-se. Repetir a atualização até ao fim: também se mantêm.
- [x] **A26.** Desinstalação cancelada, com o 1.1.0. Desinstalar, responder Sim e carregar logo em Cancelar. O StrongWall continua instalado e, passados uns segundos e **sem abrir nada**, `Get-Service StrongWall` mostra `Running`. É este código que protege a próxima atualização.
- [x] **A27.** Definições ilegíveis. Com duas exceções criadas, em PowerShell como administrador: `Stop-Process -Name StrongWall -Force`, e logo a seguir `Set-Content C:\ProgramData\StrongWall\config 'x'`. Quando o serviço voltar, abrir o StrongWall: avisa que usou a cópia, e as duas exceções estão no Gerir.
- [x] **A31.** Reiniciar várias vezes: o ícone do tabuleiro aparece sempre. (À parte, 330 reinícios em seis máquinas sem falhar: [run 51390242101](https://github.com/njardim/StrongWall/actions/runs/51390242101).)
- [x] **A29.** Auditoria do Windows depois de uma falha. Em PowerShell como administrador, ver o valor de `auditpol /get /subcategory:"{0CCE9226-69AE-11D9-BED3-505054503030}"`. Ligar a aprendizagem: o valor passa a incluir falhas. `Stop-Process -Name StrongWall -Force`, esperar que o serviço volte e repetir o comando: o valor é o inicial.
- [x] **A22.** Desinstalar pede administrador. Depois, a rede volta ao normal e `Get-NetFirewallRule | Where-Object Group -eq 'StrongWall'` não devolve nada.

Para ver se a rede abre no A21, deixe isto a correr em PowerShell durante a instalação. Cada linha deve mostrar um código diferente de 0; um 0 quer dizer que o `curl.exe`, que não tem permissão, chegou à Internet:

```powershell
while ($true) { curl.exe -s -o NUL -m 2 https://example.com; "$(Get-Date -Format T) $LASTEXITCODE"; Start-Sleep -Milliseconds 500 }
```

## B. Recolhem factos, não bloqueiam

- [ ] **B1 (E6).** Na conta normal: `reg query "HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules" /f StrongWall`. Se mostrar regras com caminhos de programas, a lista do que é permitido lê-se por aí sem password.
- [ ] **B2 (E1).** Em PowerShell como administrador, ver se remover por nome apaga uma ou as duas regras:

```powershell
$fw = New-Object -ComObject HNetCfg.FwPolicy2
1..2 | ForEach-Object { $r = New-Object -ComObject HNetCfg.FWRule; $r.Name = 'SWTest'; $r.Enabled = $false; $fw.Rules.Add($r) }
$fw.Rules.Remove('SWTest')
@($fw.Rules | Where-Object Name -eq 'SWTest').Count
$fw.Rules.Remove('SWTest')
```

- [ ] **B3 (E3).** Com DNS manual e, se possível, uma VPN ativa: os nomes resolvem, e não há avisos sobre a Windows Firewall no tabuleiro nem no registo.
- [ ] **B4 (E5).** Com o servidor DHCP noutra sub-rede (relay): a VM obtém endereço depois de reiniciar.
- [ ] **B5.** Ecrã a 150% e 200%: textos e botões inteiros na janela da password, em Gerir e nos pedidos da aprendizagem automática. Automatizado a 100% (tema claro) e a 150% (tema escuro), e passou; falta 200%. Em ecrãs com menos de cerca de 1016 píxeis úteis de largura, as últimas colunas das ligações ficam para lá da margem da janela.
- [ ] **B6 (E2).** Só com um programa de teste próprio: um processo sem elevação não consegue ler a memória do tabuleiro elevado nem as teclas escritas nele.

O E4 já está respondido: a suite passa no CI com o `System.Text.Json` 10.

## Se algo falhar

Anote o número do teste, o que aconteceu e a hora, e junte as linhas dessa hora de `C:\ProgramData\StrongWall\logs\service.log`. O registo contém caminhos de programas, por isso reveja-o antes de o partilhar.

## Integrar

1. #14 em `main`; mudar a base do #15 para `main` e integrar; mudar a base do #16 para `main` e integrar.
2. Usar sempre "Create a merge commit". Com squash, o #15 e o #16 passam a ter conflitos com o que já foi integrado.
3. Integrar não publica nada: só uma tag `v*` cria uma release.
