#!/usr/bin/env python3
"""
vulnerableapp.py — Intentionally Vulnerable Python Application
===============================================================
This file is a DELIBERATELY INSECURE demonstration target for PySpector.
It is designed to trigger as many of PySpector's detection rules as possible,
including AST-based rules, regex pattern rules, and inter-procedural taint
analysis rules.

DO NOT deploy, run in production, or use any code from this file in real projects.
This file exists solely to showcase PySpector's detection capabilities.
"""

# ──────────────────────────────────────────────────────────────────────────────
# IMPORTS (some of these are themselves flagged by rules)
# ──────────────────────────────────────────────────────────────────────────────
import os
import sys
import json
import pickle
import hashlib
import subprocess
import tempfile
import random
import marshal
import yaml
import xml.etree.ElementTree as ET
import ssl
import re
import functools
import shlex
import builtins
import sqlite3
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional
from Crypto.Cipher import AES          # pycrypto — flagged by PY204
from flask import Flask, request, session, make_response
from django.conf import settings       # noqa — triggers Django rules in context

# ──────────────────────────────────────────────────────────────────────────────
# HARDCODED SECRETS (triggers G101, G102, G103, G104, AI404, AI002, CFG001)
# ──────────────────────────────────────────────────────────────────────────────

# G101 – hardcoded password
database_password   = "SuperSecret123!"
api_key             = "sk-prod-abcdef1234567890"
authkey             = "myHardcodedAuthKey99"
secret              = "topsecretvalue_XYZ"

# G102 – hardcoded private key
RSA_PRIVATE_KEY = """
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xHn/ygWep4PAtEsHAQQTJmLMakm7VWkqhpyF
-----END RSA PRIVATE KEY-----
"""

# G103 – blank password
blank_password = ""
passwd         = ''

# G104 – hardcoded JWT secret
jwt_secret = "my_jwt_secret_key_hardcoded"
jwt_key    = "another_jwt_key_1234"

# AI002 – hardcoded Anthropic key
ANTHROPIC_API_KEY = "sk-ant-api03-FAKEKEYFORTESTING-ABCDEF1234567890ABCDEF"

# AI404 – Hugging Face token
hf_token = "hf_ABcDefGhIjKlMnOpQrStUv"

# AWS credentials (CFG001 pattern, also AUTH711)
aws_access_key_id     = "AKIAIOSFODNN7EXAMPLE"
aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# Default admin credentials (ADMIN795 / AUTH711)
admin_username = "admin"
admin_password = "password"

# Django-style secret key with "changeme" (CONFIG804)
SECRET_KEY = "django-insecure-changeme-abc123"

# ──────────────────────────────────────────────────────────────────────────────
# FLASK APPLICATION SETUP
# ──────────────────────────────────────────────────────────────────────────────

app = Flask(__name__)
app.secret_key = secret

# G403 – Flask debug mode enabled
app.run(host="0.0.0.0", debug=True)   # also G401

# ──────────────────────────────────────────────────────────────────────────────
# SECTION 1 — DANGEROUS CODE EXECUTION (PY001, PY305, PY500, SEC501, SEC507)
# ──────────────────────────────────────────────────────────────────────────────

def run_user_expression(user_input: str) -> Any:
    """Directly evaluates user-supplied Python expressions. (PY001 — AST)"""
    return eval(user_input)                         # AST: Call(func.id=eval)


def run_user_code(code_block: str) -> None:
    """Executes arbitrary user-supplied code. (PY305 / SEC501 — AST + regex)"""
    exec(code_block)                                # AST: Call(func.id=exec)
    builtins.exec(code_block)                       # PY500 — AST: builtins.exec


def compile_and_run(source: str) -> None:
    """Compiles and executes source code from user input. (PY515 / SHELL645)"""
    code = compile(source, "<string>", "exec")      # AST: Call(func.attr=compile)
    exec(code)


def method_exec_demo(obj: Any, payload: str) -> None:
    """Method-based exec call. (PY507 — regex)"""
    obj.exec(payload)                               # regex: \.exec\s*\(


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 2 — OS COMMAND INJECTION (PY103, PY106, SEC502, PY503, PROC819)
# ──────────────────────────────────────────────────────────────────────────────

def ping_host(hostname: str) -> str:
    """Passes user input directly to os.system. (PY103 — AST)"""
    os.system(f"ping -c 1 {hostname}")              # AST: Call(func.value.id=os, func.attr=system)


def open_process(command: str) -> str:
    """Uses os.popen with user-supplied command. (PROC819 — AST)"""
    return os.popen(command).read()                 # AST: Call(func.value.id=os, func.attr=popen)


def run_subprocess_shell(cmd: str) -> str:
    """Runs a shell command with shell=True. (PY106 / SEC502 — AST + regex)"""
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return result.stdout


def popen_shell(cmd: str) -> None:
    """subprocess.Popen with shell=True. (PY503 / SHELL602 — regex)"""
    subprocess.Popen(cmd, shell=True)               # AST: Popen + shell=True


def call_shell(user_cmd: str) -> None:
    """subprocess.call with shell=True. (SHELL689 — regex)"""
    subprocess.call(user_cmd, shell=True)


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 3 — SQL INJECTION (PY101, SQL586, SHELL631, PERM650, SQL693)
# ──────────────────────────────────────────────────────────────────────────────

def get_user_by_name_unsafe(name: str) -> Optional[Dict]:
    """Classic SQL injection via string formatting. (PY101 — regex)"""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    # Direct string formatting in execute — multiple rule IDs cover this pattern
    cursor.execute(f"SELECT * FROM users WHERE name = '%s'" % name)
    return cursor.fetchone()


def delete_record_unsafe(record_id: str) -> None:
    """SQL injection in DELETE query. (SHELL631 / SQL586 — regex)"""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM records WHERE id = '%s' DELETE FROM records WHERE id = '%s'" % (record_id, record_id))


def update_user_unsafe(username: str, new_email: str) -> None:
    """SQL injection in UPDATE query. (SQL693 — regex)"""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.executemany(f"SELECT * FROM users WHERE name = '%s' UPDATE users SET email=? WHERE name='%s'" % (username, username), [])


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 4 — INSECURE DESERIALIZATION (PY002, PY301, PY302, PY303, DESER723, AI201, AI204)
# ──────────────────────────────────────────────────────────────────────────────

def load_user_pickle(data: bytes) -> Any:
    """Deserializes untrusted pickle data. (PY002 — AST)"""
    return pickle.loads(data)                       # AST: Call(func.value.id=pickle, func.attr=loads)


def load_pickle_file(filepath: str) -> Any:
    """Loads a pickle file from disk. (PY301 — AST)"""
    with open(filepath, "rb") as f:
        return pickle.load(f)                       # AST: Call(func.attr=load, func.value.id=pickle)


def parse_yaml_unsafe(yaml_string: str) -> Any:
    """Loads YAML without safe_load. (PY107 / PY302 — AST + regex)"""
    return yaml.load(yaml_string)                   # AST: Call(func.value.id=yaml, func.attr=load)


def parse_xml_unsafe(xml_string: str) -> Any:
    """Parses XML vulnerable to XML bombs. (PY303 — regex)"""
    return ET.fromstring(xml_string)                # regex: xml\.etree\.ElementTree\.(parse|fromstring)


def deserialize_marshal(raw: bytes) -> Any:
    """Unsafe marshal deserialization. (DESER723 — AST)"""
    return marshal.loads(raw)                       # AST: Call(func.value.id=marshal, func.attr=loads)


def load_ai_model_pickle(model_path: str) -> Any:
    """Loads an AI model using pickle — dangerous for untrusted sources. (AI201)"""
    with open(model_path, "rb") as f:
        return pickle.load(f)


def load_sklearn_joblib(path: str) -> Any:
    """Joblib load — unsafe for untrusted models. (AI204 — regex)"""
    import joblib
    return joblib.load(path)                        # regex: joblib\.load


def load_pytorch_model(path: str) -> Any:
    """torch.load is insecure for untrusted model files. (AI202 — regex)"""
    import torch
    return torch.load(path)                         # regex: torch\.load


def load_keras_model(path: str) -> Any:
    """keras load_model is insecure. (AI203 — regex)"""
    import keras
    return keras.models.load_model(path)            # regex: keras\.models\.load_model


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 5 — WEAK CRYPTOGRAPHY (PY201, PY202, PY203, PY204, HASH807, RAND810, CRYPTO708)
# ──────────────────────────────────────────────────────────────────────────────

def hash_password_md5(password: str) -> str:
    """Uses MD5 for password hashing. (PY201 — AST)"""
    return hashlib.md5(password.encode()).hexdigest()  # AST: Call(func.value.id=hashlib, func.attr=md5)


def hash_password_sha1(password: str) -> str:
    """Uses SHA1 for hashing. (PY202 — AST)"""
    return hashlib.sha1(password.encode()).hexdigest() # AST: Call(func.value.id=hashlib, func.attr=sha1)


def hash_password_sha256_wrong(password: str) -> str:
    """Uses SHA256 for passwords — should use bcrypt/argon2. (HASH807 — AST)"""
    return hashlib.sha256(password.encode()).hexdigest()


def weak_ssl_context() -> ssl.SSLContext:
    """Creates an insecure SSL context using deprecated protocol. (PY203 / CRYPTO532 — regex)"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)         # regex: ssl\.PROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1)
    return ctx


def generate_token_insecure() -> str:
    """Uses predictable random for token generation. (RAND810 / CRYPTO708 — AST + regex)"""
    token = random.choice("abcdefghijklmnopqrstuvwxyz0123456789")  # AST: random.choice
    salt  = random.randint(0, 99999)                               # regex: random\.(randint|random)\(
    return f"{token}{salt}"


def encrypt_pycrypto(data: bytes, key: bytes) -> bytes:
    """Uses pycrypto — discouraged due to known CVEs. (PY204 — regex)"""
    # The import at the top already triggers the 'from Crypto' pattern
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 6 — TAINT ANALYSIS TARGETS (PY102 — inter-procedural)
# ──────────────────────────────────────────────────────────────────────────────

def get_tainted_input() -> str:
    """Taint source: user-controlled data from HTTP request. (TS001)"""
    return request.get("user_query")                # taint source: request.get


def sanitize_input(data: str) -> str:
    """Properly sanitizes data for shell use. (SN001 — shlex.quote)"""
    return shlex.quote(data)


def run_command_with_tainted_input() -> str:
    """
    Taint flow: request.get → subprocess.run without sanitization.
    (PY102 — taint analysis: TS001 → SK001, no SN001 in path)
    """
    user_query = request.get("search")             # tainted source
    # Tainted data flows directly into subprocess.run — Critical taint hit
    result = subprocess.run(user_query, shell=True, capture_output=True, text=True)
    return result.stdout


def indirect_taint_flow(user_data: str) -> None:
    """
    Inter-procedural taint: user_data parameter propagates to subprocess.
    Demonstrates cross-function taint tracking.
    """
    command = f"grep {user_data} /var/log/app.log"
    subprocess.run(command, shell=True)


def taint_via_helper(raw_input: str) -> str:
    """Passes tainted data through a helper — taint propagation via summary."""
    processed = _wrap_in_quotes_unsafely(raw_input)
    subprocess.run(processed, shell=True)
    return processed


def _wrap_in_quotes_unsafely(s: str) -> str:
    """Helper that passes its argument straight to its return value."""
    return s  # param[0] flows to return — captured in FunctionSummary


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 7 — PATH TRAVERSAL & FILE SYSTEM (DIR735, PATH813, SYMLINK816,
#             FILE526, FILE528, PERM527, TEMP529, PY304)
# ──────────────────────────────────────────────────────────────────────────────

def read_user_file(filename: str) -> str:
    """Path traversal via user-supplied filename. (DIR735 — regex)"""
    # Direct path join with potential ../../../ in filename
    path = os.path.join("/var/www/uploads", filename)   # regex: \.\./
    with open(path, "r") as f:
        return f.read()


def path_join_traversal(base: str, user_path: str) -> str:
    """os.path.join with .. in path — path traversal risk. (PATH813 — regex)"""
    full = os.path.join(base, "../config/secrets.cfg")  # regex: os\.path\.join\(.*\.\.
    return open(full).read()


def create_symlink_unsafe(src: str, dst: str) -> None:
    """Creates a symlink without checking target. (SYMLINK816 — AST)"""
    os.symlink(src, dst)                                # AST: Call(func.value.id=os, func.attr=symlink)


def access_passwd_file() -> str:
    """Reads /etc/passwd directly. (FILE528 / SEC504 — regex)"""
    with open("/etc/passwd", "r") as f:                 # regex: open\s*\(\s*['"]/etc/passwd
        return f.read()


def insecure_tempfile() -> str:
    """Insecure temp file creation — race condition risk. (PY304 — regex)"""
    return tempfile.mktemp(suffix=".tmp")               # regex: tempfile\.mktemp


def read_via_attribute(path: str) -> str:
    """File read via attribute access chain. (PY505 / FILE526 — AST)"""
    return open(path).read()                            # AST: Attribute(attr=read, value.func.id=open)


def chmod_777(filepath: str) -> None:
    """Sets world-writable permissions. (PERM527 / PERM568 / PERM702 — regex in .sh, pattern match)"""
    os.system(f"chmod 777 {filepath}")


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 8 — NETWORK & SSL (G405, NET705, AI501, AI503)
# ──────────────────────────────────────────────────────────────────────────────

import requests as req_lib


def fetch_without_tls_verification(url: str) -> str:
    """Disables TLS certificate verification. (G405 / NET705 — AST + regex)"""
    resp = req_lib.get(url, verify=False)           # AST: keywords.*.arg=verify + value=False
    return resp.text


def fetch_internal_endpoint(user_url: str) -> str:
    """
    SSRF: user-controlled URL passed to requests.get.
    (AI501 — taint analysis: AITS05/06 → AISK08)
    """
    user_url = request.args.get("redirect_url")    # taint source
    return req_lib.get(user_url).text              # taint sink


def shell_tool_usage() -> None:
    """Direct shell tool usage in agent context. (AI503 — regex)"""
    from langchain.tools import ShellTool           # regex: ShellTool
    tool = ShellTool()
    tool.run("ls -la")


def create_sql_agent_unsafe() -> None:
    """SQL agent with direct execution capabilities. (AI504 — regex)"""
    from langchain_community.agent_toolkits import create_sql_agent
    create_sql_agent(llm=None, db=None)             # regex: create_sql_agent


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 9 — PROMPT INJECTION & AI/LLM VULNERABILITIES (AI102, AI106, AI301,
#             AI302, AI303, AI401, AI402)
# ──────────────────────────────────────────────────────────────────────────────

def build_prompt_with_user_input(user_message: str) -> str:
    """
    Constructs LLM prompt via f-string from user input — prompt injection risk.
    (AI102 — regex: \.invoke\s*\(\s*f[\"'])
    """
    from langchain.chains import LLMChain
    chain = LLMChain(llm=None, prompt=None)
    return chain.invoke(f"Answer the user: {user_message}")   # regex: \.invoke\s*\(\s*f[\"']


def use_llm_math_chain(expression: str) -> str:
    """
    LLMMathChain uses eval() internally — dangerous with user input. (AI106 — AST)
    """
    from langchain.chains import LLMMathChain       # AST: Call(func.id=LLMMathChain)
    chain = LLMMathChain(llm=None)
    return chain.run(expression)


def load_training_data_from_url() -> Any:
    """Loads training data from a remote URL without verification. (AI301 — regex)"""
    import pandas as pd
    return pd.read_csv("https://raw.githubusercontent.com/untrusted/data.csv")  # regex: pd\.read_csv.*https://


def load_unpinned_dataset() -> Any:
    """Loads a HuggingFace dataset without pinning a revision. (AI302 — regex)"""
    from datasets import load_dataset
    return load_dataset("some_dataset")             # regex: load_dataset\s*\(  (without revision)


def train_without_validation(model: Any, X: Any, y: Any) -> None:
    """Trains a model without data validation steps. (AI303 — regex)"""
    model.fit(X, y)                                 # regex: model\.fit\(


def expose_gradio_public() -> None:
    """Exposes Gradio app publicly via ngrok. (AI401 — regex)"""
    import gradio as gr
    iface = gr.Interface(fn=lambda x: x, inputs="text", outputs="text")
    iface.launch(share=True)                        # regex: \.launch\(share=True\)


def enable_langchain_debug() -> None:
    """Enables verbose LangChain logging — may leak prompts/responses. (AI402 — regex)"""
    import langchain
    langchain.debug = True                          # regex: langchain\.debug\s*=\s*True


def download_model_http() -> None:
    """Downloads model weights over plain HTTP. (AI403 — regex)"""
    from transformers import AutoModel
    model = AutoModel.from_pretrained("http://unsaferepo.com/model")  # regex: from_pretrained.*http://


def hardcode_system_message() -> str:
    """Hardcoded system message — easily extractable. (AI405 — regex)"""
    system_message = "You are a helpful assistant with access to all data."  # regex: system_message\s*=\s*[\"']
    return system_message


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 10 — WEB SECURITY MISCONFIGURATIONS (G401, G402, G403, G404, G405,
#              CSRF747, DJG513, CORS780, COOKIE792, HTTPS789, XSS714, HTTP750)
# ──────────────────────────────────────────────────────────────────────────────

# G402 — Django DEBUG=True in settings file
DEBUG = True

# G404 — CSRF middleware commented out
# 'django.middleware.csrf.CsrfViewMiddleware',

# G401 — Flask bound to 0.0.0.0
@app.route("/public")
def public_endpoint():
    return "OK"


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")

    # AUTH711 — comparing against "admin"
    if username == "admin" and password == admin_password:
        session["user"] = username

    # TIMING759 — non-constant-time password comparison
    if password == database_password:
        return "Authenticated"

    return "Denied"


@app.route("/set_cookie")
def insecure_cookie():
    """Sets a cookie without secure/httponly flags. (COOKIE792 — regex)"""
    resp = make_response("Cookie set")
    resp.set_cookie("session_id", "abc123", secure=False)   # regex: set_cookie.*secure=False
    return resp


@app.route("/upload", methods=["POST"])
def upload_file():
    """Unrestricted file upload — no type or size validation. (UPLOAD753 — regex)"""
    f = request.FILES["file"]
    f.save(f"/var/www/uploads/{f.filename}")        # regex: request\.FILES\[.*\]\.save\(
    return "Uploaded"


@app.route("/api/data", methods=["POST"])
def api_endpoint():
    """API endpoint without rate limiting. (API777 — regex)"""
    return json.dumps({"status": "ok"})             # regex: @app\.route.*methods.*POST


@app.route("/user")
def get_user():
    """
    User enumeration via specific DB lookup. (ENUM762 — regex)
    """
    from django.contrib.auth.models import User
    username = request.args.get("username")
    user = User.objects.get(username=username)      # regex: User\.objects\.get\(username=
    return str(user)


# Django CSRF bypass decorator (DJG513 / CSRF747)
def csrf_exempt_view(request):
    """Uses @csrf_exempt — CSRF bypass. (DJG513 / CSRF747 — regex)"""
    return "OK"
csrf_exempt_view = csrf_exempt(csrf_exempt_view)    # triggers both patterns


# CORS wildcard (CORS780)
CORS_HEADERS = {"Access-Control-Allow-Origin": "*"}  # regex: Access-Control-Allow-Origin\s*:\s*\*


# HTTPS not enforced (HTTPS789)
SECURE_SSL_REDIRECT = False                           # regex: SECURE_SSL_REDIRECT\s*=\s*False


# XSS via |safe in templates (XSS714 — file_pattern *.html, but also detectable in py)
TEMPLATE_SNIPPET = "{{ user_comment|safe }}"          # regex: \|safe\b


# HTTP response splitting (HTTP750)
def response_split_demo(header_val: str):
    """HTTP response splitting. (HTTP750 — regex)"""
    from django.http import HttpResponse
    return HttpResponse(f"Value: {header_val}\r\nX-Injected: evil")  # regex: HttpResponse.*\\r\\n


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 11 — INFORMATION DISCLOSURE & LOGGING (INFO738, LOG741, DEBUG798,
#              PRINT1146, REPR858)
# ──────────────────────────────────────────────────────────────────────────────

def expose_error(e: Exception) -> None:
    """Prints full traceback to the user. (INFO738 — regex)"""
    import traceback
    traceback.print_exc()                           # regex: traceback\.print_exc\(


def log_with_injection(user_input: str) -> None:
    """Log injection via user-controlled format string. (LOG741 — regex)"""
    logging.info("User action: %s" % user_input)   # regex: logging\.(info|...).*%s


def debug_print_secrets() -> None:
    """Prints sensitive data to stdout. (DEBUG798 — regex)"""
    print(f"password={database_password} secret={secret}")   # regex: print.*password.*secret
    print(f"API key: {api_key}")


def repr_sensitive(obj: Any) -> str:
    """Exposes internal state via repr. (REPR858 — AST)"""
    return repr(obj)                                # AST: Call(func.id=repr)


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 12 — DYNAMIC IMPORTS & REFLECTION (IMPORT825, GETATTR828, SETATTR831,
#              DELATTR834, GLOBALS843, VARS840, LOCALS846, DIR849)
# ──────────────────────────────────────────────────────────────────────────────

def dynamic_import_demo(module_name: str) -> Any:
    """Dynamic import with user-controlled module name. (IMPORT825 — AST)"""
    return __import__(module_name)                  # AST: Call(func.id=__import__)


def unsafe_getattr(obj: Any, attr_name: str) -> Any:
    """Gets attribute by name from user input. (GETATTR828 — AST)"""
    return getattr(obj, attr_name)                  # AST: Call(func.id=getattr)


def unsafe_setattr(obj: Any, attr_name: str, value: Any) -> None:
    """Sets attribute from user input. (SETATTR831 — AST)"""
    setattr(obj, attr_name, value)                  # AST: Call(func.id=setattr)


def unsafe_delattr(obj: Any, attr_name: str) -> None:
    """Deletes attribute from user input. (DELATTR834 — AST)"""
    delattr(obj, attr_name)                         # AST: Call(func.id=delattr)


def expose_globals() -> Dict:
    """Returns global namespace. (GLOBALS843 — AST)"""
    return globals()                                # AST: Call(func.id=globals)


def expose_vars(obj: Any) -> Dict:
    """Exposes internal dict of object. (VARS840 — AST)"""
    return vars(obj)                                # AST: Call(func.id=vars)


def expose_locals() -> Dict:
    """Exposes local namespace. (LOCALS846 — AST)"""
    return locals()                                 # AST: Call(func.id=locals)


def expose_dir(obj: Any) -> List:
    """Exposes all attributes of an object. (DIR849 — AST)"""
    return dir(obj)                                 # AST: Call(func.id=dir)


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 13 — SESSION, AUTHENTICATION & JWT (SESS744, TOKEN771, OAUTH774,
#              BRUTE765, WEAK768)
# ──────────────────────────────────────────────────────────────────────────────

def create_jwt_token(payload: Dict) -> str:
    """Creates JWT without enforcing expiration. (TOKEN771 — regex)"""
    import jwt
    return jwt.encode(payload, jwt_secret, algorithm="HS256")  # regex: jwt\.encode\s*\(


def session_fixation_demo() -> None:
    """Session fixation — does not regenerate session ID. (SESS744 — regex)"""
    session["username"] = request.form.get("user")  # regex: session\[.*\]\s*=.*request\.


def oauth_without_state() -> str:
    """OAuth authorization without state parameter. (OAUTH774 — regex)"""
    oauth_url = "https://provider.com/oauth/authorize?client_id=abc"  # regex: oauth.*authorize
    return oauth_url


def weak_password_check(password: str) -> bool:
    """Password policy allows very short passwords. (WEAK768 — regex)"""
    return len(password) < 4                        # regex: len\(password\)\s*<\s*[1-6]


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 14 — REGEX DoS, FORMAT STRINGS, OVERFLOW (REGEX870, FORMAT864,
#              FSTRING867, POW1095)
# ──────────────────────────────────────────────────────────────────────────────

def redos_vulnerable(user_input: str) -> bool:
    """Regex with nested quantifiers — ReDoS risk. (REGEX870 — regex)"""
    pattern = r"(a+)*(b+)*"                         # regex: \(.*\+.*\*
    return bool(re.match(pattern, user_input))


def format_string_attack(template: str, value: str) -> str:
    """Format string vulnerability. (FORMAT864 — AST)"""
    return template.format(value)                   # AST: Call(func.attr=format)


def f_string_injection(user_data: str) -> str:
    """F-string with user data. (FSTRING867 — regex)"""
    return f"Hello {user_data}, welcome!"           # regex: f[\"'][^\"']*\{.*\}[^\"']*[\"']


def power_dos(base: int, exp_input: str) -> int:
    """pow() with user-controlled exponent — computational DoS. (POW1095 — AST)"""
    exponent = int(exp_input)
    return pow(base, exponent)                      # AST: Call(func.id=pow)


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 15 — ENVIRONMENT, PRIVILEGE & RACE CONDITIONS (ENV822, PRIV726,
#              RACE729, MEM732)
# ──────────────────────────────────────────────────────────────────────────────

def env_injection(key_suffix: str) -> Optional[str]:
    """Environment variable injection. (ENV822 — regex)"""
    return os.environ["APP_" + key_suffix]          # regex: os\.environ\[.*\+.*\]


def escalate_privileges() -> None:
    """Sets UID — privilege escalation risk. (PRIV726 — regex)"""
    os.setuid(0)                                    # regex: os\.setuid\(


def race_condition_demo(filepath: str) -> str:
    """TOCTOU race condition. (RACE729 — regex)"""
    if os.path.exists(filepath):                    # regex: os\.path\.exists.*open\(
        with open(filepath, "r") as f:
            return f.read()
    return ""


def memory_exhaustion(size_input: str) -> List:
    """Unbounded list allocation. (MEM732 — regex)"""
    n = int(size_input)
    return [] * n                                   # regex: \[\]\s*\*\s*\w+


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 16 — SUPPLY CHAIN & IaC (DKR001, DKR002, K8S001, K8S002, TF001)
# ──────────────────────────────────────────────────────────────────────────────

# The following strings simulate content that would appear in Dockerfile/YAML/TF files.
# PySpector scans all file types, so embedding these patterns triggers multi-file rules.

DOCKERFILE_FRAGMENT = """
FROM ubuntu:latest
ENV PASSWORD mysecretpassword123
ENV SECRET_KEY hardcodedsecret
"""

K8S_MANIFEST_FRAGMENT = """
spec:
  containers:
    - name: app
      securityContext:
        privileged: true
        allowPrivilegeEscalation: true
"""

TERRAFORM_FRAGMENT = """
resource "aws_s3_bucket" "data" {
  acl = "public-read"
}
"""

NGINX_CONF_FRAGMENT = """
add_header Content-Security-Policy "default-src 'self' 'unsafe-inline'";
add_header X-Frame-Options ALLOW;
add_header Authorization: Bearer hardcoded_token_here
"""


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 17 — MISCELLANEOUS DANGEROUS BUILTINS
#              (INPUT1143, OPEN1149, BYTES1005, CHR1017, INT1038, etc.)
# ──────────────────────────────────────────────────────────────────────────────

def read_raw_input() -> str:
    """Reads raw user input without validation. (INPUT1143 — AST)"""
    return input("Enter command: ")                 # AST: Call(func.id=input)


def open_user_path(path_str: str) -> str:
    """Opens a file at a user-supplied path. (OPEN1149 — AST)"""
    return open(path_str).read()                    # AST: Call(func.id=open)


def chr_injection(codepoint_str: str) -> str:
    """Creates a character from user-supplied code point. (CHR1017 — AST)"""
    return chr(int(codepoint_str))                  # AST: Call(func.id=chr)


def int_overflow(user_val: str) -> int:
    """Integer conversion without bounds checking. (INT1038 — AST)"""
    return int(user_val)                            # AST: Call(func.id=int)


def expose_id(obj: Any) -> int:
    """Exposes object memory address. (ID1134 — AST)"""
    return id(obj)                                  # AST: Call(func.id=id)


def hash_object(obj: Any) -> int:
    """Python hash — not cryptographically secure. (HASH1137 — AST)"""
    return hash(obj)                                # AST: Call(func.id=hash)


def bytes_from_user(encoding_input: str) -> bytes:
    """Creates bytes from user-supplied encoding string. (BYTES1005 — AST)"""
    return bytes("hello", encoding_input)           # AST: Call(func.id=bytes)


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 18 — JSON & XML PROCESSING (PY511 / JSON612 — AST)
# ──────────────────────────────────────────────────────────────────────────────

def parse_untrusted_json(raw: str) -> Any:
    """Parses JSON from untrusted source without schema validation. (PY511 / JSON612 — AST)"""
    return json.loads(raw)                          # AST: Call(func.value.id=json, func.attr=loads)


def parse_untrusted_json_2(raw: str) -> Any:
    """Second JSON loads call for coverage. (JSON612 — AST)"""
    data = json.loads(raw)                          # AST: Call(func.value.id=json, func.attr=loads)
    return data.get("command")


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 19 — CACHE POISONING & CLICKJACKING (CACHE756, CLICK783, MIME786)
# ──────────────────────────────────────────────────────────────────────────────

def cache_with_user_key(key_suffix: str) -> None:
    """Cache key derived from request data — cache poisoning risk. (CACHE756 — regex)"""
    from django.core.cache import cache
    cache.set("user_" + request.args.get("id"), "data", timeout=300)  # regex: cache\.set\(.*request\.


def response_without_frame_options() -> Any:
    """HTTP response without X-Frame-Options. (CLICK783 — regex)"""
    from django.http import HttpResponse
    return HttpResponse("<h1>Hello</h1>")           # regex: HttpResponse\s*\(


def response_with_mime(content: str) -> Any:
    """Response with explicit content_type — MIME sniffing risk. (MIME786 — regex)"""
    from django.http import HttpResponse
    return HttpResponse(content, content_type="application/octet-stream")  # regex: content_type=


# ──────────────────────────────────────────────────────────────────────────────
# SECTION 20 — XPATH & LDAP INJECTION (XPATH720, LDAP717)
# ──────────────────────────────────────────────────────────────────────────────

def xpath_injection(user_val: str) -> Any:
    """XPath query with user-controlled value. (XPATH720 — regex)"""
    tree = ET.parse("config.xml")
    return tree.xpath(f"//user[name=%s]" % user_val)   # regex: xpath\(.*%s


def ldap_injection(username: str) -> Any:
    """LDAP search filter with user input. (LDAP717 — regex)"""
    import ldap
    conn = ldap.initialize("ldap://localhost")
    return conn.search("dc=example,dc=com", ldap.SCOPE_SUBTREE, filter="(uid=%s)" % username)  # regex: \.search\(.*filter.*%s


# ──────────────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ──────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=== PySpector Vulnerable Demo Application ===")
    print("This application intentionally contains hundreds of security issues.")
    print("Run: pyspector scan vulnerableapp.py --ai")
    print("Or:  pyspector scan vulnerableapp.py --ai -f html -o report.html")
