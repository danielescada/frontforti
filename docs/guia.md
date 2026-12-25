# Guia do FrontForti

[Início](../README.md) · [English](guide.md)

## Instalação manual

Para o Arch Linux, siga o [passo a passo com makepkg](../README.md#instalação-no-arch-linux). Em outras distribuições, instale Git, GNU Make, Python 3.10 ou superior, PySide6 com Qt SVG e Qt DBus, OpenFortiVPN 1.24.2 ou superior, PPP (`pppd`) e polkit com `pkexec` e um agente de autenticação gráfico. O `pinentry` é opcional.

Use uma versão atualizada do OpenFortiVPN fornecida pela sua distribuição. A versão base indica compatibilidade. Você pode manter uma versão mais recente instalada.

Na pasta do projeto, confira os arquivos antes de instalar o componente privilegiado.

```sh
make test
sudo make VERSION="$(make version)" install
frontforti
```

A suíte usa uma janela em memória e um cliente simulado. Para testar o cliente real com um servidor de demonstração em uma rede isolada, use `make test-loopback`. O teste exige namespaces de usuário e de rede, iproute2 e OpenSSL. A instalação coloca a interface, o auxiliar e a política do polkit em `/usr`. Para remover uma instalação manual, use `sudo make uninstall` na mesma pasta. Os perfis pessoais são preservados.

## Terminal

```sh
frontforti --list-profiles
frontforti --connect "Example VPN"
frontforti --status
frontforti --disconnect
frontforti --minimized
frontforti --config vpn.conf
```

Use o nome exato e único do perfil. `--connect` solicita a conexão na sessão gráfica e pode ser combinado com `--minimized`. Se a interface já estiver aberta, o pedido segue pelo D-Bus. Caso contrário, o processo permanece aberto enquanto o aplicativo estiver em execução. Use `--status` para acompanhar o resultado. `warning` indica túnel aberto com avisos.

`--config` abre uma revisão antes de conectar uma única vez. O arquivo original e os perfis salvos ficam intactos. Senhas, cookies e códigos são solicitados na interface. Para adicionar permanentemente, use **Import configuration**.

## Perfis e autenticação

<p align="center"><img src="screenshots/profile.png" width="500" alt="Formulário Add profile com endereço, porta, autenticação e FortiToken Mobile"></p>

Use **Ctrl+N** para criar um perfil. Com a VPN desconectada, clique no lápis para editar ou na seta ao lado do nome para alternar entre perfis.

| Opção em Connection | Como usar |
| --- | --- |
| **Gateway**, **Port** e **Realm** | Separe o endereço da porta. Preencha o domínio de autenticação apenas se a equipe de TI fornecer um. |
| **Username and password** | Informe a senha da VPN ao conectar. O pedido do polkit autoriza a alteração da rede no Linux. |
| **FortiToken Mobile** | Escolha **Push when available** para receber uma notificação ou **Use one-time code** para digitar o código do aplicativo. As opções dependem do servidor. |
| **Browser sign-in (SAML)** | Conclua o login no navegador padrão. A porta de retorno local é 8020 por padrão. |
| **Client certificate or smart card** | Em **Security**, selecione o certificado e a chave PEM ou indique um identificador PKCS#11 compatível. |
| **Administrator configuration** | Informe apenas o nome do arquivo gerenciado pela equipe de TI em `/etc/openfortivpn/`. Confira o destino e os avisos antes de aceitar. |

Em **FortiToken Mobile**, a opção **Enter code before connecting** solicita o código após a autorização do sistema. O auxiliar aguarda o primeiro desafio válido por até 60 segundos antes de descartar o código. Se necessário, a interface solicita outro. Somente a preferência fica no perfil.

**Security** aceita seletores PKCS#11 de token, objeto, biblioteca e slot. A compatibilidade depende do provedor instalado. URLs com módulos externos, consultas ou fontes de PIN são recusadas. **Secret entry** pode usar um pinentry gráfico instalado pelo sistema.

## Certificados

Se a validação falhar, abra **Review certificate**. A tela mostra o perfil, o servidor e a impressão digital do certificado rejeitado, quando fornecida pelo OpenFortiVPN.

<p align="center"><img src="screenshots/certificate.png" width="465" alt="Revisão da impressão digital SHA-256 com a opção de confiança desativada antes da confirmação"></p>

1. Peça a impressão digital SHA-256 à equipe de TI por um canal independente. Confira o endereço do servidor e os 64 dígitos. Você pode colar o valor recebido no campo de comparação.
2. Se houver diferença ou dúvida, clique em **Cancel**. Se a equipe confirmar o certificado e o uso da exceção, marque a confirmação, clique em **Trust for this profile** e conecte novamente.
3. A exceção permite aceitar aquele certificado mesmo se o nome, o emissor ou a validade falharem na verificação. Para revogá-la, abra **Edit profile → Security → Trusted SHA-256 → Manage**, remova a entrada e salve o perfil. Adicionar uma impressão nova mantém as anteriores.

## Diagnóstico

Em **Ctrl+L → Diagnostics**, confira a versão, os recursos anunciados pelo cliente, os componentes locais e o que o perfil pede para rotas e DNS. A verificação é local. Antes de conectar, o FrontForti verifica se o cliente é pelo menos o 1.24.2 e se oferece as opções necessárias. Um perfil administrativo passa pela verificação no auxiliar.

Em **Advanced → Activity detail**, selecione **Trace (filtered)** antes de conectar para ver mais etapas de DNS e roteamento. A lista na janela de atividade filtra eventos já coletados. O modo silencioso preserva alertas. Nenhum nível exibe pacotes ou a saída bruta do cliente.

**A VPN conectou, mas o site interno não abre.** Abra **Connection activity** com **Ctrl+L** e procure avisos de DNS ou rotas. Em **Edit profile → Network**, confira **Set VPN routes** e **Apply VPN DNS servers** com a equipe de TI. Salve e reconecte depois de alterar o perfil. A indicação **Connected** confirma que o túnel foi aberto. Acesso a cada recurso também depende das rotas, do DNS e das permissões no servidor.

**O pedido de autorização não aparece.** Verifique o agente gráfico do polkit e confira em **Ctrl+L** se o auxiliar está instalado. `make run` abre a interface local. A conexão usa o auxiliar instalado no sistema.

**A janela sumiu.** No KDE Plasma, GNOME, Cinnamon ou COSMIC, use a bandeja se estiver disponível. Sem bandeja, abra o FrontForti novamente pelo menu de aplicativos para restaurar a janela via D-Bus. Se a sessão também não oferecer esse recurso, a janela fica minimizada.

## Privacidade

Os perfis ficam em `~/.config/frontforti/profiles.json` ou em `$XDG_CONFIG_HOME/frontforti/profiles.json`. As permissões são `0700` na pasta e `0600` no arquivo. O perfil pessoal pode incluir usuário, endereço e caminhos locais. Senhas, códigos temporários e cookies são solicitados durante a conexão.

Arquivos exportados guardam opções exclusivas da interface em comentários `# frontforti`. Para usar um perfil de cookie com o cliente nativo, passe `--cookie-on-stdin` na linha de comando. **Review omitted settings** permite restaurar separadamente proxy, interface, pinentry e syslog filtrado.

A importação descarta segredos e exige que você escolha novamente chaves, certificados e exceções de confiança. Confira o conteúdo antes de compartilhar uma exportação. O histórico da janela é limpo ao sair. A opção de envio de eventos filtrados ao syslog é independente.

## Compatibilidade

A [verificação de opções](../tests/test_compatibility.py) usa como referência o OpenFortiVPN 1.24.2 para Linux com pppd e resolvconf. As 41 opções longas anunciadas nessa compilação têm os seguintes tratamentos.

| Opções | Como usar |
| --- | --- |
| 23 de conexão, rede, TLS e PPP | Configure no editor de perfil. O FrontForti repassa a interface de rede separadamente com `--ifname`. |
| 3 atalhos para desativar rotas e DNS | Desmarque **Set VPN routes**, **Apply VPN DNS servers** ou **Let pppd request peer DNS**. |
| 5 de credenciais | Senha, código, senha da chave e cookie passam por canais privados. As duas opções de cookie usam a entrada padrão do cliente. |
| 5 da interface | Configuração, ajuda, versão, pinentry e syslog têm controles próprios. A saída detalhada é filtrada mesmo em **Trace**. |
| 5 administrativas | `pppd-call`, `pppd-plugin`, `pppd-log`, `insecure-ssl` e `seclevel-1` exigem um arquivo controlado pelo administrador e confirmação dos riscos. |

Importe arquivos regulares do seu usuário ou do administrador, sem permissão de escrita para o grupo ou outros usuários. Se o perfil salvo mudar durante a autorização ou enquanto você digita a senha, a tentativa é interrompida. Reabra o aplicativo e confira o perfil antes de tentar novamente.

Para reproduzir a conferência, execute `make test-client` com a versão de referência. Ela verifica a lista de opções e a leitura de duas configurações sem destino. Use `make test-commands` para testar o D-Bus em uma sessão privada e `make test-stage` para testar o auxiliar com Bubblewrap. Em `test-client` e `test-loopback`, use `CLIENT=/caminho/para/openfortivpn` para selecionar outro binário. A simulação termina antes do PPP. Valide o túnel, as rotas, o DNS e o dispositivo de autenticação no seu ambiente.

## Versionamento

Use `make version` em um clone completo. O sufixo vem de `git rev-list --count HEAD`, incluindo commits de merge. A versão base fica em `frontforti/__init__.py`. Antes de marcar uma versão, mantenha `ARCHIVE_REVISION` igual à contagem prevista para o commit da tag, para que a cópia sem `.git` produza o mesmo pacote. A tag usa a versão exata, sem prefixo.
