import os
import sys

sys.path.insert(0, os.path.abspath("../src"))

project = "crypt-charm"
copyright = "2023-2026, Lê Quốc Dũng, Huỳnh Nguyễn Uyển Nhi"
author = "Lê Quốc Dũng"
version = "0.1"
release = "0.1.0"

extensions = [
    "sphinx_togglebutton",
    "sphinx_design",
    "sphinx_proof",
    "sphinxcontrib.bibtex",
    "sphinx.ext.graphviz",
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",
]

language = "vi"

proof_minimal_theme = True

bibtex_bibfiles = ["refs.bib"]
bibtex_default_style = "plain"

html_title = "crypt-charm"
html_theme = "furo"
html_static_path = ["_static"]
html_css_files = ["mystyles.css"]
html_copy_source = False

graphviz_output_format = "svg"

# Charm cần libpbc/libgmp; mock để build tài liệu API ở máy không cài Charm.
autodoc_mock_imports = ["charm", "flask", "jinja2", "werkzeug"]
autodoc_member_order = "bysource"
autodoc_typehints = "description"

mathjax3_config = {
    "tex": {
        "macros": {
            "ZZ": r"\mathbb{Z}",
            "Zp": r"\mathbb{Z}_p",
            "GG": r"\mathbb{G}",
            "GT": r"\mathbb{G}_T",
            "Hash": r"\mathsf{H}",
            "pk": r"\mathsf{pk}",
            "sk": r"\mathsf{sk}",
            "PK": r"\mathsf{PK}",
            "SK": r"\mathsf{SK}",
            "GPP": r"\mathsf{GPP}",
            "CT": r"\mathsf{CT}",
            "USK": r"\mathsf{USK}",
            "UK": r"\mathsf{UK}",
            "Enc": r"\mathsf{Enc}",
            "Dec": r"\mathsf{Dec}",
            "KDF": r"\mathsf{KDF}",
            "attr": r"\mathsf{attr}",
            "le": r"\leqslant",
            "leq": r"\leqslant",
            "ge": r"\geqslant",
            "geq": r"\geqslant",
        }
    },
    "chtml": {"mtextInheritFont": "true"},
}

numfig_format = {
    "figure": "Hình %s",
    "table": "Bảng %s",
}

numfig = True
numfig_secnum_depth = 2
pygments_style = "default"

exclude_patterns = ["_build", "Thumbs.db", ".DS_Store"]
