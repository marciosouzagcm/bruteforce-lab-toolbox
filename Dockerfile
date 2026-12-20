# Laboratório de força bruta (FTP/DVWA/SMB) + evidências + relatório. Veja o README.md.
# Uso previsto: contêiner "atacante" equivalente ao Kali, apontado para VMs vulneráveis
# (Metasploitable2, DVWA) em rede isolada. Nenhum alvo é incluído na imagem.
FROM python:3.12-slim-bookworm

ARG TZ=America/Sao_Paulo
ENV DEBIAN_FRONTEND=noninteractive \
    TZ=${TZ} \
    LANG=C.UTF-8 \
    PIPX_HOME=/opt/pipx \
    PIPX_BIN_DIR=/usr/local/bin \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# medusa          -> força bruta (FTP, HTTP form, SMB/smbnt)
# nmap            -> varredura de serviços e scripts NSE (smb-enum-users, smb-enum-shares)
# smbclient       -> validação manual de sessões/compartilhamentos SMB
# ftp (tnftp)     -> validação manual de login FTP
# curl, jq        -> inspeção do formulário web (DVWA) e token CSRF
# whois, dnsutils -> apoio de rede
# libimage-exiftool-perl, qpdf, p7zip-full -> higiene/empacotamento do relatório final
# tesseract-ocr*  -> leitura automática das evidências (achados.json --auto)
# fonts-dejavu-core, util-linux -> renderização dos PNGs (render_png.py usa `script`)
RUN apt-get update && apt-get install -y --no-install-recommends \
        medusa nmap smbclient ftp whois dnsutils curl jq iproute2 iputils-ping \
        openssl ca-certificates tzdata \
        libimage-exiftool-perl qpdf p7zip-full tesseract-ocr tesseract-ocr-por \
        fonts-dejavu-core util-linux git less nano procps \
    && ln -sf "/usr/share/zoneinfo/${TZ}" /etc/localtime && echo "${TZ}" > /etc/timezone \
    && rm -rf /var/lib/apt/lists/*

# gerador de relatório (reportlab) e renderizador de evidências (pillow)
RUN pip install reportlab pillow pipx \
 && pipx install enum4linux-ng

COPY scripts/render_png.py gerar_relatorio.py caso.env.example scripts/entry.sh /opt/lab/
COPY scripts/cap scripts/lab-init scripts/lab-check scripts/lab-help /usr/local/bin/
COPY wordlists/usuarios.txt wordlists/senhas.txt /opt/lab/wordlists/
COPY etc/bashrc /etc/lab/bashrc
RUN chmod +x /opt/lab/entry.sh /opt/lab/render_png.py \
        /usr/local/bin/cap /usr/local/bin/lab-init /usr/local/bin/lab-check /usr/local/bin/lab-help \
 && mkdir -p /case

WORKDIR /case
ENTRYPOINT ["/opt/lab/entry.sh"]
