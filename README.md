# FrontForti

**Português** · [English](README.en.md) · [Guia de uso](docs/guia.md) · [Licença MIT](LICENSE)

O FrontForti é uma interface gráfica para o [OpenFortiVPN](https://github.com/adrienverge/openfortivpn) no Linux. Escolha um perfil, clique em **Connect** e acompanhe a conexão pela janela ou pela bandeja do sistema. O OpenFortiVPN estabelece o túnel e aplica as configurações de rede.

<p align="center">
  <img src="docs/screenshots/idle.png" width="32%" alt="Perfil pronto para conectar no tema claro">
  <img src="docs/screenshots/push.png" width="32%" alt="Aguardando aprovação no FortiToken Mobile no tema escuro">
  <img src="docs/screenshots/up.png" width="32%" alt="VPN conectada com contador de duração no tema OLED">
</p>

*Interface real nos temas Light, Dark e OLED. O perfil e os estados de conexão são de demonstração.*

## Instalação no Arch Linux

Com Git, `base-devel` e OpenFortiVPN 1.24.2 ou superior disponíveis, execute como usuário comum. O `makepkg` vai pedir autorização para instalar as dependências e o pacote.

```sh
git clone https://github.com/danielescada/frontforti.git
cd frontforti
makepkg -si
frontforti
```

Em outras distribuições, consulte o [guia de instalação](docs/guia.md#instalação-manual). Abra a interface como usuário comum. O sistema pede autorização separadamente para configurar a VPN.

## Primeira conexão

1. Clique em **Add profile** ou use **Import configuration** para abrir um arquivo do OpenFortiVPN.
2. Em **Gateway**, informe o endereço fornecido pela sua equipe de TI, sem `https://`. Confira **Port** e **Sign-in method**. Deixe **Username** vazio se preferir informá-lo a cada conexão.
3. Clique em **Save profile** e depois em **Connect**. Se a empresa usar FortiToken Mobile, aprove a solicitação que você iniciou ou digite o código temporário quando solicitado.
4. Feche a janela para manter a VPN em segundo plano. Use a bandeja ou abra o aplicativo novamente. **Disconnect** encerra a conexão e **Ctrl+Q** fecha o aplicativo.

Se aparecer **Review certificate**, confirme a impressão digital SHA-256 completa com a equipe de TI por outro canal antes de confiar no certificado. [Veja como conferir e remover uma exceção](docs/guia.md#certificados).

## Onde encontrar cada opção

| Quero… | Onde ir |
| --- | --- |
| Usar login pelo navegador ou certificado | **Edit profile → Connection → Sign-in method** |
| Ajustar rotas, DNS ou proxy | **Edit profile → Network** |
| Entender por que um site interno não abre | **Ctrl+L** para ver a atividade e [guia de diagnóstico](docs/guia.md#diagnóstico) |
| Trocar o tema | **Appearance** no rodapé |

## Versão e licença

A versão segue `OpenFortiVPN-commits`. **1.24.2-7** usa o [OpenFortiVPN 1.24.2](https://github.com/adrienverge/openfortivpn/tree/v1.24.2) como base e corresponde ao sétimo commit do FrontForti. Veja a [cobertura e os limites de segurança](docs/guia.md#compatibilidade). Consulte a versão instalada com `frontforti --version`.

Projeto independente sob a [licença MIT](LICENSE). O OpenFortiVPN é instalado separadamente e mantém sua própria licença.
