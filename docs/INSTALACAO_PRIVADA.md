# Instalacao neutra e repositório privado (Deploy Key)

Este fluxo não exige Huawei, MikroTik, A10, IPs, ASN, PPPoE ou pools CGNAT no momento da instalação.

## Servidor novo, antes de ter acesso ao GitHub privado

Como o repositório privado não permite baixar nem o bootstrap sem autenticação, copie **somente**
`scripts/bootstrap-private.sh` para o servidor (SCP, por exemplo), ou cole seu conteúdo no terminal.
Não execute `curl` anônimo do repositório depois de torná-lo privado.

No servidor (arquivo previamente copiado):

```bash
sudo bash /tmp/bootstrap-private.sh --public-host IP_OU_DOMINIO
```

O bootstrap:
1. Gera uma chave **ED25519 exclusiva desse servidor** em `/root/.ssh/orbyflow_deploy_ed25519`.
2. Mostra **somente a chave pública** (arquivo .pub).
3. Exibe o endereço `https://github.com/Br10Consultoria/FastNetMon/settings/keys`.
4. Aguarda cadastro em **Settings > Deploy keys > Add deploy key**. Não marque **Allow write access**.
5. Cada vez que você pressiona Enter, testa o acesso ao repositório; só continua quando autorizado.
6. Clona ou atualiza `/opt/orbymon`, configura `core.sshCommand` e executa o instalador.

A chave privada não é enviada ao GitHub e o script **nunca imprime seu conteúdo**.
O GitHub oferece deploy keys de leitura para um único repositório; cada servidor deve ter sua própria.

### Servidor já clonado (como na migração atual)

```bash
cd /opt/orbymon
sudo bash scripts/bootstrap-private.sh --public-host IP_OU_DOMINIO
```

Esse fluxo preserva o clone e troca a origem remota HTTPS por SSH. Em futuras atualizações:

```bash
sudo git -C /opt/orbymon pull --ff-only origin main
```

> O fluxo precisa de rede liberada para SSH `github.com:22`; se estiver bloqueada, o teste não passará.
> A chave de deploy sem senha é adequada para serviço automatizado somente quando o root do servidor
> estiver protegido. Remova a deploy key no GitHub se o servidor for comprometido.

## Sem integrar fabricante durante a instalação

```bash
sudo bash /opt/orbymon/scripts/install.sh --public-host IP_OU_DOMINIO
```

Comportamento padrão:
- Instala MariaDB, Python, painel HTTPS 8443, Grafana HTTPS 3000, dashboards,
  segurança, backups, alertas e módulos internos.
- Prepara tabelas e diretórios, mas **não liga coletores Huawei, MikroTik ou receptor NAT A10**.
- Não cadastra redes, ASN, IPs, interfaces ou pools de clientes inventados.
- Perfil de rede fica vazio, `source=none` e detecção `enabled=false`.
- Os serviços específicos não são obrigatórios na verificação final.

Para ativar coletor Huawei explicitamente:

```bash
sudo bash scripts/install.sh --public-host IP_OU_DOMINIO --huawei
```

Para ativar coletor MikroTik explicitamente:

```bash
sudo bash scripts/install.sh --public-host IP_OU_DOMINIO --mikrotik
```

O receptor A10 só é iniciado com `--a10-ip IP_DO_A10`. Configurar fluxos e
scopes/limites de detecção no painel depende dos IPs reais do provedor.
Ativar apenas o coletor não ativa automaticamente detecção nem BGP.

**Instalação em equipamento existente:** a rotina preserva os arquivos de configuração
já criados e não apaga os dados. Não desliga automaticamente os coletores que
o administrador já havia habilitado antes da mudança para o modo neutro.
