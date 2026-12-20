#!/usr/bin/env python3
"""
Gerador de relatório — Laboratório de força bruta (FTP / DVWA / SMB)
Uso (dentro da pasta do caso, ex.: ~/lab/LAB-BRUTEFORCE-001):
    python3 gerar_relatorio.py --init     # cria achados.json para preencher
    python3 gerar_relatorio.py --auto     # lê evidencias/ e brutos/ e pré-preenche
    python3 gerar_relatorio.py            # gera relatorio/relatorio_final.pdf
Requer: pip install reportlab pillow
"""
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (BaseDocTemplate, Frame, Image, KeepTogether,
                                PageBreak, PageTemplate, Paragraph, Preformatted,
                                Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

JSON_FILE = Path("achados.json")
OUT_DIR = Path("relatorio")
OUT_FILE = OUT_DIR / "relatorio_final.pdf"
EVID_DIR = Path("evidencias")

RISCOS = ["Crítico", "Alto", "Médio", "Baixo", "Informativo"]
COR_RISCO = {
    "Crítico": colors.HexColor("#b71c1c"),
    "Alto": colors.HexColor("#e65100"),
    "Médio": colors.HexColor("#f9a825"),
    "Baixo": colors.HexColor("#2e7d32"),
    "Informativo": colors.HexColor("#1565c0"),
}

DISCLAIMER = (
    "Este relatório documenta um exercício educacional de força bruta (FTP, formulário web e SMB), "
    "realizado exclusivamente em ambiente de laboratório isolado (rede host-only, sem acesso à "
    "internet e sem rota para qualquer rede de terceiros), contra máquinas virtuais intencionalmente "
    "vulneráveis e de propriedade do próprio analista (Metasploitable2 e DVWA — Damn Vulnerable Web "
    "Application). Nenhum sistema de terceiros, público ou de produção foi acessado, testado ou "
    "afetado. O objetivo é didático: validar o funcionamento de ataques de dicionário/força bruta "
    "contra serviços deliberadamente fracos e propor medidas de mitigação, no contexto do desafio "
    "prático de segurança ofensiva da plataforma DIO (Digital Innovation One). Este relatório não "
    "deve ser usado como modelo para testes contra sistemas sem autorização expressa do proprietário: "
    "fazê-lo pode configurar crime previsto no art. 154-A do Código Penal brasileiro (invasão de "
    "dispositivo informático), além de infração à Lei Geral de Proteção de Dados (Lei nº 13.709/2018) "
    "quando dados pessoais de terceiros estiverem envolvidos."
)

FERRAMENTAS = [
    ("Medusa", "medusa -h <ip> -u <user>|-U wordlist -P wordlist -M <módulo>",
     "Força bruta paralela (FTP, formulário HTTP, SMB/smbnt)"),
    ("Nmap", "nmap -Pn -sV -p 21,80,139,445 <ip>; nmap --script smb-enum-users,smb-enum-shares -p445 <ip>",
     "Descoberta de serviços e enumeração via NSE"),
    ("enum4linux-ng", "enum4linux-ng -A <ip>",
     "Enumeração de usuários, grupos e compartilhamentos SMB (RID cycling, sessão nula)"),
    ("smbclient", "smbclient -L //<ip>/ -N ; smbclient //<ip>/<share> -U <user>%<senha>",
     "Validação manual de sessão/compartilhamento SMB após encontrar credencial"),
    ("curl / navegador", "curl -s -c cookie.txt http://<ip>/dvwa/login.php",
     "Inspeção do formulário de login do DVWA (campo user_token / CSRF) antes do ataque"),
    ("ftp (cliente)", "ftp <ip>", "Validação manual do login FTP encontrado"),
    ("`cap` (script próprio)", "cap <comando>", "Captura de evidência (PNG + log) com hash SHA-256 da saída"),
    ("exiftool / sha256sum", "exiftool evidencias/*.png ; sha256sum evidencias/* brutos/* > logs/hashes_sha256.txt",
     "Metadados e cadeia de custódia das evidências"),
]

RECOMENDACOES_PADRAO = {
    "FTP": [
        "Desativar login anônimo quando não for estritamente necessário.",
        "Atualizar a versão do serviço: o vsftpd 2.3.4 usado no Metasploitable2 contém a backdoor "
        "conhecida CVE-2011-2523 e não deve ser usado fora de laboratório.",
        "Aplicar senha forte, expiração de credenciais e bloqueio de conta após tentativas falhas "
        "(ex.: fail2ban, pam_tally2).",
        "Preferir SFTP/FTPS a FTP em texto claro.",
    ],
    "DVWA / aplicação web": [
        "Implementar bloqueio de conta (account lockout) e atraso progressivo após tentativas falhas.",
        "Usar CAPTCHA ou outro desafio para humanos no formulário de login.",
        "Gerar e validar um token CSRF por requisição — a própria DVWA demonstra isso nos níveis "
        "Medium/High/Impossible, tornando o replay automatizado de formulário ineficaz.",
        "Registrar e alertar sobre picos de tentativas de login (WAF, rate limiting por IP/usuário).",
        "Nunca usar senha padrão/fraca em produção; habilitar múltiplo fator de autenticação (MFA).",
    ],
    "SMB": [
        "Desativar sessões nulas/anônimas e a enumeração de usuários sem autenticação.",
        "Desativar o SMBv1 e habilitar a assinatura de pacotes (SMB signing).",
        "Aplicar política de bloqueio de conta e senha forte também nas contas locais/de serviço.",
        "Segmentar a rede: servidores de arquivos não devem ficar expostos à rede de usuários ou à internet.",
    ],
    "Geral (defesa em profundidade)": [
        "Monitorar e alertar sobre tentativas repetidas de autenticação (auditd, fail2ban, SIEM).",
        "Adotar autenticação multifator sempre que o serviço suportar.",
        "Repetir os três testes após aplicar as mitigações, para validar o antes/depois.",
        "Nunca reutilizar as wordlists deste laboratório contra sistemas de terceiros.",
    ],
}


def template_json():
    achados = []
    for i in range(1, 10):
        achados.append({
            # nome de exemplo: propositalmente diferente de achado_NN.png (o que o `cap` gera),
            # para não colidir com evidências reais quando --auto rodar depois de --init.
            "arquivo": f"EXEMPLO_renomeie_para_achado_{i:02d}.png",
            "titulo": f"TÍTULO DO ACHADO {i:02d}",
            "descricao": "Descreva o teste realizado, o serviço-alvo e o resultado observado.",
            "fonte_1": "Comando/ferramenta que gerou a evidência",
            "fonte_2": "Segunda confirmação (ex.: validação manual com smbclient/ftp, ou nmap)",
            "url": "",
            "data_coleta": "",
            "risco": "Informativo",
            "recomendacao": "Ação específica de mitigação para este achado",
        })
    return {
        "caso": {
            "id": "LAB-BRUTEFORCE-001",
            "analista": "Márcio Almeida de Souza",
            "curso": "Desafio DIO — Kali Linux, Medusa e ambientes vulneráveis",
            "ambiente": "VirtualBox, rede host-only isolada (sem saída para a internet)",
            "ip_kali": "192.168.56.101",
            "ip_alvo": "192.168.56.102",
            "servicos_testados": ["FTP (vsftpd) - Metasploitable2", "DVWA - formulário de login (HTTP)",
                                   "SMB (Samba) - Metasploitable2, com enumeração de usuários"],
            "wordlists": "wordlists/usuarios.txt e wordlists/senhas.txt (listas pequenas, de laboratório)",
            "periodo": "PERÍODO DO TESTE",
            "finalidade": "Exercício educacional de força bruta e boas práticas de mitigação, em ambiente "
                          "controlado, para o desafio prático de segurança ofensiva da DIO",
            "data_relatorio": datetime.now().strftime("%d/%m/%Y"),
            "data_encerramento_lab": "",
        },
        "resumo_executivo": "Escreva 1 parágrafo em linguagem simples: o que foi testado, o que funcionou, "
                            "o que falhou (e por quê) e a principal recomendação.",
        "achados": achados,
    }


# ---------- modo automático: varre evidencias/ e brutos/ ----------
ANSI = re.compile(r"\x1b\[[0-9;]*m")
PLACEHOLDERS = ("TÍTULO DO ACHADO", "Descreva", "Comando/ferramenta", "Segunda confirmação",
                "Ação específica", "https://...")
RISK_HINTS = [
    ("Crítico", r"ACCOUNT FOUND.*\b(root|admin|administrator|sa)\b|vsftpd\s*2\.3\.4|CVE-2011-2523"),
    ("Alto", r"ACCOUNT FOUND|anonymous login|guest account is active|null session|NT_STATUS_OK"),
    ("Médio", r"Account:\s*\S+|Domain Admins|RID[ -]?[Cc]ycling|smb-enum-users|smb-enum-shares"),
]
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")


def vazio(v):
    return (not v) or any(str(v).startswith(p) for p in PLACEHOLDERS)


def sha256_arquivo(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for bloco in iter(lambda: f.read(1 << 20), b""):
            h.update(bloco)
    return h.hexdigest()


def ocr(path):
    """Extrai o texto do print com o tesseract (se instalado)."""
    if not shutil.which("tesseract"):
        return None
    for lang in ("por+eng", "eng"):
        r = subprocess.run(["tesseract", str(path), "-", "-l", lang], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout
    return ""


def sugerir_risco(texto):
    texto = re.sub(r"\[sudo\][^\n]*", "", texto or "")
    for nivel, rx in RISK_HINTS:
        if re.search(rx, texto or "", re.I):
            return nivel
    return "Informativo"


def novo_achado(nome):
    t = template_json()["achados"][0].copy()
    t["arquivo"] = nome
    return t


def auto_scan(dados):
    imgs = sorted(p for p in EVID_DIR.glob("achado_*") if p.suffix.lower() in (".png", ".jpg", ".jpeg"))
    if not imgs:
        sys.exit("Nenhum evidencias/achado_*.png encontrado.")
    existentes = {a["arquivo"]: a for a in dados["achados"]}
    tem_ocr = shutil.which("tesseract") is not None
    if not tem_ocr:
        print("AVISO: tesseract não instalado. Seguindo sem OCR: só data, hash e ordem dos arquivos.")
    lista = []
    for p in imgs:
        a = existentes.get(p.name) or novo_achado(p.name)
        novo = p.name not in existentes
        texto = ocr(p) if tem_ocr else None
        a["sha256"] = sha256_arquivo(p)
        if vazio(a.get("data_coleta")):
            a["data_coleta"] = datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
        if texto:
            m = URL_RE.search(texto)
            if m and vazio(a.get("url")):
                a["url"] = m.group(0).rstrip(".,;")
            if vazio(a.get("titulo")):
                a["titulo"] = f"{p.stem.replace('_', ' ').capitalize()} (revisar título)"
            sug = sugerir_risco(texto)
            if novo or (a.get("revisar") and a.get("risco") == "Informativo"):
                a["risco"] = sug
            a["ocr"] = re.sub(r"\s+", " ", texto).strip()[:500]
        elif vazio(a.get("titulo")):
            a["titulo"] = f"{p.stem.replace('_', ' ').capitalize()} (revisar título)"
        if novo:
            a["revisar"] = True
        lista.append(a)
    dados["achados"] = lista
    return dados


def resumo_brutos():
    """Lê brutos/ e devolve uma lista (arquivo, resumo) para o Anexo e para ajudar a escrever os achados."""
    B = Path("brutos")
    out = []

    for p in sorted(B.glob("medusa_*.txt")):
        texto = ANSI.sub("", p.read_text(errors="replace"))
        creds = re.findall(r"ACCOUNT FOUND:\s*(.+)", texto)
        if creds:
            out.append((p.name, f"{len(creds)} credencial(is) encontrada(s): " + "; ".join(creds[:20])))
        else:
            falhas = len(re.findall(r"ACCOUNT CHECK", texto))
            out.append((p.name, f"Nenhuma credencial encontrada ({falhas} tentativa(s) registrada(s) no log)."))
    for p in sorted(list(B.glob("enum4linux*.txt")) + list(B.glob("smb_users_*.txt"))):
        texto = p.read_text(errors="replace")
        usuarios = sorted(set(re.findall(r"Account:\s*([^\s]+)", texto)) or
                           set(re.findall(r"user:\[([^\]]+)\]", texto, re.I)))
        out.append((p.name, f"{len(usuarios)} usuário(s) enumerado(s): " + (", ".join(usuarios[:40]) or "nenhum")))
    for p in sorted(B.glob("smbclient_*.txt")):
        out.append((p.name, "Validação manual de sessão/compartilhamento SMB registrada (ver log)."))
    for p in sorted(B.glob("dvwa_*.txt")):
        out.append((p.name, "Inspeção do formulário/token do DVWA registrada (ver log)."))
    rx = re.compile(r"^(\d+/(?:tcp|udp))\s+open\s+(\S+)\s*(.*)$")
    for p in sorted(B.glob("nmap_*.nmap")):
        portas = []
        for l in p.read_text(errors="replace").splitlines():
            m = rx.match(l.strip())
            if m:
                portas.append(f"{m.group(1)} {m.group(2)} {m.group(3)}".strip())
        out.append((p.name, f"{len(portas)} porta(s) aberta(s): " + ("; ".join(portas) or "nenhuma")))
    return out


# ---------- estilos ----------
ss = getSampleStyleSheet()
ST = {
    "titulo": ParagraphStyle("titulo", parent=ss["Title"], fontSize=26, leading=32, alignment=TA_CENTER),
    "sub": ParagraphStyle("sub", parent=ss["Normal"], fontSize=13, leading=18, alignment=TA_CENTER),
    "h1": ParagraphStyle("h1", parent=ss["Heading1"], fontSize=16, spaceAfter=8, textColor=colors.HexColor("#0d2b45")),
    "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12.5, spaceAfter=4, textColor=colors.HexColor("#0d2b45")),
    "p": ParagraphStyle("p", parent=ss["BodyText"], fontSize=10, leading=14, alignment=TA_JUSTIFY),
    "small": ParagraphStyle("small", parent=ss["BodyText"], fontSize=8.5, leading=11),
    "cell": ParagraphStyle("cell", parent=ss["BodyText"], fontSize=8.5, leading=11),
    "box": ParagraphStyle("box", parent=ss["BodyText"], fontSize=9.5, leading=13, alignment=TA_JUSTIFY,
                          borderColor=colors.grey, borderWidth=0.8, borderPadding=8, backColor=colors.HexColor("#f4f6f8")),
}


def P(txt, style="p"):
    return Paragraph(escape(str(txt)), ST[style])


def Pm(txt, style="p"):
    """Paragraph que aceita marcação (<b>, <br/>)."""
    return Paragraph(txt, ST[style])


class Doc(BaseDocTemplate):
    def __init__(self, filename, caso_id, **kw):
        super().__init__(filename, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
                         topMargin=2 * cm, bottomMargin=2 * cm, **kw)
        self.caso_id = caso_id
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="f")
        self.addPageTemplates([PageTemplate(id="p", frames=frame, onPage=self.rodape)])

    def rodape(self, canv, doc):
        canv.saveState()
        canv.setFont("Helvetica", 8)
        canv.setFillColor(colors.grey)
        canv.drawString(2 * cm, 1.1 * cm, f"{self.caso_id} | LABORATÓRIO EDUCACIONAL")
        canv.drawRightString(A4[0] - 2 * cm, 1.1 * cm, f"Página {doc.page}")
        canv.restoreState()

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph) and flowable.style.name == "h1":
            self.notify("TOCEntry", (0, flowable.getPlainText(), self.page))


def imagem_ajustada(path, max_w, max_h):
    iw, ih = ImageReader(str(path)).getSize()
    esc = min(max_w / iw, max_h / ih, 1.0)
    return Image(str(path), width=iw * esc, height=ih * esc)


def tabela_kv(linhas, col1=4.6 * cm):
    data = [[Pm(f"<b>{escape(k)}</b>", "cell"), P(v, "cell")] for k, v in linhas]
    t = Table(data, colWidths=[col1, 17 * cm - col1])
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef2f5")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    return t


def ler_texto(path, limite=200):
    p = Path(path)
    if not p.exists():
        return None
    linhas = p.read_text(errors="replace").splitlines()
    extra = len(linhas) - limite
    linhas = linhas[:limite]
    if extra > 0:
        linhas.append(f"... ({extra} linhas omitidas; arquivo completo mantido em {p})")
    return "\n".join(linhas)


def montar(dados):
    caso = dados["caso"]
    achados = dados["achados"]
    story = []

    # 1. Capa
    story += [Spacer(1, 6 * cm), P("LABORATÓRIO DE FORÇA BRUTA", "titulo"),
              Spacer(1, 0.3 * cm), P("FTP · Formulário Web (DVWA) · SMB", "sub"),
              Spacer(1, 0.6 * cm), P(f"Caso {caso['id']}", "sub"),
              P(caso.get("curso", ""), "sub"), Spacer(1, 1.5 * cm),
              P(f"Analista: {caso['analista']}", "sub"),
              P(f"Data: {caso['data_relatorio']}", "sub"),
              Spacer(1, 2 * cm), P("AMBIENTE DE LABORATÓRIO ISOLADO — USO EDUCACIONAL", "sub"), PageBreak()]

    # Sumário
    story.append(Paragraph("Sumário", ST["h2"]))
    toc = TableOfContents()
    toc.levelStyles = [ParagraphStyle("toc0", fontSize=10, leading=15)]
    story += [toc, PageBreak()]

    # 2. Disclaimer + ambiente
    story += [Paragraph("2. Disclaimer legal e ambiente de teste", ST["h1"]), P(DISCLAIMER, "box"),
              Spacer(1, 0.5 * cm),
              tabela_kv([("Analista", caso["analista"]), ("Contexto", caso.get("curso", "")),
                         ("Ambiente", caso["ambiente"]), ("Período", caso["periodo"]),
                         ("Finalidade", caso["finalidade"])]),
              PageBreak()]

    # 3. Termo (autodeclaração de laboratório controlado)
    story.append(Paragraph("3. Termo de uso em ambiente controlado", ST["h1"]))
    termo = (
        f"Eu, <b>{escape(caso['analista'])}</b>, declaro que os testes de força bruta descritos neste "
        f"relatório foram executados exclusivamente contra máquinas virtuais de minha propriedade "
        f"({escape(', '.join(caso['servicos_testados']))}), em rede host-only isolada do VirtualBox "
        f"({escape(caso['ambiente'])}), sem qualquer acesso à internet ou a redes de terceiros durante "
        f"os testes. Nenhum sistema fora deste laboratório foi acessado, varrido ou testado. As "
        f"wordlists usadas são pequenas e de laboratório, não devendo ser reaproveitadas contra "
        f"sistemas reais sem autorização expressa do proprietário. Este relatório tem finalidade "
        f"exclusivamente educacional, no contexto de {escape(caso['finalidade'].lower())}."
    )
    story.append(Pm(termo, "box"))
    story.append(Spacer(1, 0.4 * cm))
    rede_img = next((p for p in [EVID_DIR / "topologia_rede.png", EVID_DIR / "rede_hostonly.png"] if p.exists()), None)
    if rede_img:
        story += [P("Evidência da configuração da rede host-only (VirtualBox):", "small"),
                  imagem_ajustada(rede_img, 17 * cm, 12 * cm)]
    else:
        story.append(P("Sugestão: anexe em evidencias/topologia_rede.png um print das configurações de rede "
                       "host-only do VirtualBox para reforçar que o laboratório está isolado.", "small"))
    story.append(PageBreak())

    # 4. Resumo executivo
    cont = Counter(a["risco"] for a in achados)
    story += [Paragraph("4. Resumo executivo", ST["h1"]), P(dados["resumo_executivo"]), Spacer(1, 0.5 * cm)]
    linhas = [[P("Classificação", "cell"), P("Quantidade", "cell")]]
    for r in RISCOS:
        linhas.append([P(r, "cell"), P(cont.get(r, 0), "cell")])
    linhas.append([Pm("<b>Total</b>", "cell"), Pm(f"<b>{len(achados)}</b>", "cell")])
    t = Table(linhas, colWidths=[6 * cm, 4 * cm])
    estilo = [("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
              ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f5"))]
    for i, r in enumerate(RISCOS, start=1):
        estilo.append(("TEXTCOLOR", (0, i), (0, i), COR_RISCO[r]))
    t.setStyle(TableStyle(estilo))
    story += [t, PageBreak()]

    # 5. Escopo e ambiente de teste
    story += [Paragraph("5. Escopo e ambiente de teste", ST["h1"]),
              tabela_kv([("IP do Kali (atacante)", caso["ip_kali"]), ("IP do alvo (Metasploitable2/DVWA)", caso["ip_alvo"]),
                         ("Rede", caso["ambiente"]), ("Serviços testados", "; ".join(caso["servicos_testados"])),
                         ("Wordlists", caso["wordlists"])]),
              Spacer(1, 0.4 * cm), Paragraph("Fora do escopo", ST["h2"]),
              P("Qualquer host fora da rede host-only deste laboratório; qualquer sistema de terceiros, "
                "público ou de produção; engenharia social; uso das wordlists deste projeto fora do "
                "ambiente isolado descrito acima."),
              PageBreak()]

    # 6. Metodologia
    story += [Paragraph("6. Metodologia e ferramentas utilizadas", ST["h1"]),
              P("Cada teste foi documentado com captura de evidência (terminal renderizado, com data/hora, "
                "comando e código de saída) gerada pelo utilitário `cap` deste projeto. A integridade dos "
                "arquivos de evidência é garantida por hash SHA-256 (Anexo A).")]
    story.append(Spacer(1, 0.3 * cm))
    linhas = [[Pm("<b>Ferramenta</b>", "cell"), Pm("<b>Comando / uso</b>", "cell"), Pm("<b>Finalidade</b>", "cell")]]
    for n, c, u in FERRAMENTAS:
        linhas.append([P(n, "cell"), P(c, "cell"), P(u, "cell")])
    t = Table(linhas, colWidths=[3.4 * cm, 7.6 * cm, 6 * cm], repeatRows=1)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
                           ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f5")),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story += [t, PageBreak()]

    # 7. Achados
    story.append(Paragraph("7. Achados detalhados", ST["h1"]))
    for i, a in enumerate(achados, start=1):
        cor = COR_RISCO.get(a["risco"], colors.black)
        cab = Paragraph(f'Achado {i:02d}: {escape(a["titulo"])} '
                        f'<font color="{cor.hexval().replace("0x", "#")}">[{escape(a["risco"])}]</font>', ST["h2"])
        tab = tabela_kv([("Descrição", a["descricao"]), ("Fonte 1", a["fonte_1"]),
                         ("Fonte 2 (validação)", a["fonte_2"]),
                         ("Data da coleta", a["data_coleta"]), ("Risco", a["risco"]),
                         ("Arquivo de evidência", a["arquivo"])]
                        + ([("SHA-256", a["sha256"])] if a.get("sha256") else []))
        story.append(KeepTogether([cab, tab]))
        img = EVID_DIR / a["arquivo"]
        if img.exists():
            story += [Spacer(1, 0.3 * cm), imagem_ajustada(img, 17 * cm, 13 * cm)]
        else:
            story.append(P(f"[ATENÇÃO: evidência {a['arquivo']} não encontrada. Achado sem print não deve entrar no relatório.]", "small"))
        story.append(PageBreak())

    # 8. Linha do tempo dos testes
    story.append(Paragraph("8. Linha do tempo dos testes", ST["h1"]))
    resumo = resumo_brutos()
    tl = sorted((a["data_coleta"], a["titulo"], a["risco"]) for a in achados if a.get("data_coleta"))
    if tl:
        linhas = [[Pm("<b>Data/hora</b>", "cell"), Pm("<b>Teste</b>", "cell"), Pm("<b>Risco</b>", "cell")]]
        for d, t, r in tl:
            linhas.append([P(d, "cell"), P(t, "cell"), P(r, "cell")])
        t = Table(linhas, colWidths=[3.5 * cm, 10.5 * cm, 3 * cm])
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey)]))
        story.append(t)
    else:
        story.append(P("Nenhuma data de coleta preenchida nos achados (rode `relatorio --auto` para preencher "
                       "a partir da data de modificação dos arquivos em evidencias/)."))
    story.append(Spacer(1, 0.6 * cm))

    # 9. Topologia
    story.append(Paragraph("9. Topologia da rede de laboratório", ST["h1"]))
    topo = next((p for p in [EVID_DIR / "diagrama_topologia.png", Path("relatorio/diagrama_topologia.png")] if p.exists()), None)
    story.append(imagem_ajustada(topo, 17 * cm, 14 * cm) if topo else
                 P("Opcional: inclua em evidencias/diagrama_topologia.png um diagrama simples com o Kali, o "
                   "Metasploitable2/DVWA e a rede host-only entre eles."))
    story.append(PageBreak())

    # 10. Recomendações
    story.append(Paragraph("10. Recomendações de mitigação", ST["h1"]))
    for categoria, itens in RECOMENDACOES_PADRAO.items():
        story.append(Paragraph(categoria, ST["h2"]))
        for it in itens:
            story.append(P(f"• {it}"))
    espec = [(i, a) for i, a in enumerate(achados, 1) if a.get("recomendacao") and not a["recomendacao"].startswith("Ação específica")]
    if espec:
        story.append(Paragraph("Recomendações específicas por achado", ST["h2"]))
        for i, a in espec:
            story.append(P(f"• Achado {i:02d} ({a['risco']}): {a['recomendacao']}"))
    story.append(PageBreak())

    # 11. Anexos
    story.append(Paragraph("11. Anexos", ST["h1"]))
    anexos = [("Anexo A: Hashes SHA-256 das evidências", "logs/hashes_sha256.txt", 120),
              ("Anexo B: Metadados (ExifTool)", "logs/exif.txt", 80)]
    for p in sorted(Path("brutos").glob("nmap_*.nmap")):
        anexos.append((f"Anexo: {p.name}", str(p), 120))
    for tit, caminho, lim in anexos:
        txt = ler_texto(caminho, lim)
        story.append(Paragraph(tit, ST["h2"]))
        if txt and txt.strip():
            story.append(Preformatted(txt, ParagraphStyle("mono", fontName="Courier", fontSize=6.3, leading=7.8)))
        else:
            story.append(P("Arquivo vazio ou inexistente (nenhum item aplicável).", "small"))
        story.append(Spacer(1, 0.4 * cm))
    story.append(Paragraph("Anexo C: Resumo automático dos dados brutos", ST["h2"]))
    if resumo:
        linhas = [[Pm("<b>Arquivo</b>", "cell"), Pm("<b>Resumo</b>", "cell")]] + [[P(n, "cell"), P(r, "cell")] for n, r in resumo]
        t = Table(linhas, colWidths=[4.5 * cm, 12.5 * cm], repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f5"))]))
        story.append(t)
    else:
        story.append(P("Nenhum arquivo reconhecido em brutos/.", "small"))
    story.append(PageBreak())

    # 12. Encerramento do laboratório
    story += [Paragraph("12. Encerramento do laboratório e descarte", ST["h1"]),
              P(f"Eu, {caso['analista']}, declaro que, ao final deste exercício, as credenciais eventualmente "
                f"encontradas são válidas apenas para o ambiente isolado descrito neste relatório e serão "
                f"descartadas junto com os dados brutos do caso {caso['id']} até "
                f"{caso.get('data_encerramento_lab') or '____/____/______'}, mantendo-se apenas este "
                "relatório e os hashes das evidências. As máquinas virtuais serão revertidas a um snapshot "
                "limpo ou destruídas, e a rede host-only será desfeita se não houver uso futuro planejado."),
              Spacer(1, 1.2 * cm), P("Data do encerramento efetivo: ____/____/______"), Spacer(1, 1 * cm),
              P("Assinatura: ______________________________"), P(caso["analista"])]
    return story


def carregar_json():
    """Devolve o conteúdo do achados.json, ou None se não existir ou estiver vazio."""
    if not JSON_FILE.exists():
        return None
    texto = JSON_FILE.read_text(encoding="utf-8-sig")
    if not texto.strip():
        print(f"AVISO: {JSON_FILE} está vazio; será tratado como novo.")
        return None
    try:
        return json.loads(texto)
    except json.JSONDecodeError as e:
        sys.exit(f"ERRO: {JSON_FILE} tem JSON inválido (linha {e.lineno}, coluna {e.colno}): {e.msg}\n"
                 f"Corrija o arquivo (vírgula sobrando/faltando, aspas) ou renomeie-o "
                 f"(mv {JSON_FILE} {JSON_FILE}.bak) e rode --auto de novo.")


def main():
    if "--init" in sys.argv:
        if JSON_FILE.exists() and JSON_FILE.read_text(encoding="utf-8").strip():
            print(f"{JSON_FILE} já existe; não sobrescrevi.")
        else:
            JSON_FILE.write_text(json.dumps(template_json(), ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"Criado {JSON_FILE}. Preencha e rode novamente sem --init.")
        return
    if "--auto" in sys.argv:
        dados = carregar_json()
        if dados is None:
            dados = template_json()
            dados["achados"] = []
        dados = auto_scan(dados)
        JSON_FILE.write_text(json.dumps(dados, ensure_ascii=False, indent=2), encoding="utf-8")
        resumo = resumo_brutos()
        print(f"\n{len(dados['achados'])} achado(s) lidos de {EVID_DIR}/ e salvos em {JSON_FILE}.")
        print("Campos já preenchidos por você NÃO foram sobrescritos.\n")
        if resumo:
            print("Resumo dos dados brutos (use para escrever as descrições):")
            for n, r in resumo:
                print(f"  - {n}: {r}")
        print("\nRevise o achados.json: descrição, fonte_2, risco e título. Depois rode sem --auto.")
        return
    dados = carregar_json()
    if dados is None:
        sys.exit("achados.json não encontrado ou vazio. Rode: python3 gerar_relatorio.py --auto")
    pendentes = [a["arquivo"] for a in dados["achados"] if vazio(a.get("descricao")) or vazio(a.get("fonte_2")) or vazio(a.get("titulo"))]
    if pendentes:
        print("AVISO: achados com título, descrição ou fonte_2 ainda pendentes:", ", ".join(pendentes))
    revisar = [a["arquivo"] for a in dados["achados"] if a.get("revisar")]
    if revisar:
        print("AVISO: achados marcados revisar=true (mude para false após conferir):", ", ".join(revisar))
    OUT_DIR.mkdir(exist_ok=True)
    doc = Doc(str(OUT_FILE), dados["caso"]["id"], title="Relatório — Laboratório de Força Bruta", author="")
    doc.multiBuild(montar(dados))
    print(f"PDF criado: {OUT_FILE}")


if __name__ == "__main__":
    main()
