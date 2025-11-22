# app.py
# Run: python app.py (inside container via docker-compose)
import os
import uuid
import base64
import traceback
from functools import wraps

from flask import Flask, request, jsonify, Response, stream_with_context
from flask_cors import CORS

import boto3
from botocore.client import Config
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import jwt
import requests

app = Flask(__name__)
CORS(app, supports_credentials=True)

# ---------- CONFIG ----------
S3_ENDPOINT = os.environ.get("S3_ENDPOINT", "http://localhost:9000")
S3_ACCESS = os.environ.get("S3_ACCESS", "minioadmin")
S3_SECRET = os.environ.get("S3_SECRET", "minioadmin")
S3_BUCKET = os.environ.get("S3_BUCKET", "secure-share")
REGION = os.environ.get("S3_REGION", "us-east-1")

SUPABASE_URL = os.environ.get("SUPABASE_URL", "https://your-project-ref.supabase.co")
JWKS_URL = SUPABASE_URL.rstrip("/") + "/.well-known/jwks.json"

MASTER_WRAP_KEY = base64.urlsafe_b64decode(
    os.environ.get(
        "MASTER_WRAP_KEY_B64",
        base64.urlsafe_b64encode(b"default-master-key-32bytes!!").decode()
    )
)

# ---------- S3 / MinIO client ----------
s3 = boto3.client(
    "s3",
    endpoint_url=S3_ENDPOINT,
    aws_access_key_id=S3_ACCESS,
    aws_secret_access_key=S3_SECRET,
    config=Config(signature_version="s3v4"),
    region_name=REGION,
)

# In-memory metadata store (demo only)
FILES = {}

# ---------- JWKS / JWT helpers ----------
_jwks = None


def get_jwks():
    global _jwks
    if _jwks is not None:
        return _jwks

    candidates = [
        JWKS_URL,
        SUPABASE_URL.rstrip("/") + "/auth/v1/.well-known/jwks.json",
    ]
    for url in candidates:
        try:
            r = requests.get(url, timeout=5)
            r.raise_for_status()
            _jwks = r.json()
            print("get_jwks(): loaded JWKS from", url)
            return _jwks
        except Exception as e:
            print("get_jwks(): failed to load", url, e)
    print("get_jwks(): no JWKS available")
    return None


def verify_jwt(auth_header):
    if not auth_header:
        return None
    token = auth_header.split(" ", 1)[1] if auth_header.lower().startswith("bearer ") else auth_header
    try:
        unverified = jwt.get_unverified_header(token)
    except Exception as e:
        print("jwt header decode failed:", e)
        return None
    alg = (unverified.get("alg") or "").upper()

    # HS* tokens (dev convenience) - decode without verifying signature but do a basic sanity check
    if alg.startswith("HS"):
        try:
            payload = jwt.decode(token, options={"verify_signature": False})
        except Exception as e:
            print("HS decode failed:", e)
            return None
        try:
            project_ref = SUPABASE_URL.split("//", 1)[1].split(".", 1)[0]
        except Exception:
            project_ref = None
        token_ref = payload.get("ref") or payload.get("project")
        token_iss = payload.get("iss", "")
        if (token_ref and project_ref and token_ref == project_ref) or (project_ref and project_ref in token_iss):
            return payload
        print("HS token rejected by basic checks")
        return None

    # RS* tokens: verify via JWKS
    kid = unverified.get("kid")
    jwks = get_jwks()
    if not jwks or "keys" not in jwks:
        print("verify_jwt: JWKS unavailable; rejecting token")
        return None

    key = None
    for k in jwks.get("keys", []):
        if k.get("kid") == kid:
            try:
                key = jwt.algorithms.RSAAlgorithm.from_jwk(k)
            except Exception as e:
                print("from_jwk failed:", e)
            break

    if key is None:
        print("verify_jwt: no matching jwk for kid:", kid)
        return None

    try:
        payload = jwt.decode(token, key=key, algorithms=["RS256"], audience=None, options={"verify_aud": False})
        return payload
    except Exception as e:
        print("verify_jwt: jwt.decode failed:", e)
        return None


def require_auth(f):
    @wraps(f)
    def inner(*args, **kwargs):
        auth = request.headers.get("Authorization")
        user = verify_jwt(auth)
        if not user:
            return jsonify({"error": "unauthenticated"}), 401
        request.user = user
        return f(*args, **kwargs)
    return inner


# ---------- AES wrap/unwrap ----------
def wrap_key_b64(raw_key_bytes: bytes) -> str:
    aesgcm = AESGCM(MASTER_WRAP_KEY)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, raw_key_bytes, None)
    return base64.b64encode(nonce + ct).decode()


def unwrap_key_b64(wrapped_b64: str) -> bytes:
    data = base64.b64decode(wrapped_b64)
    nonce, ct = data[:12], data[12:]
    aesgcm = AESGCM(MASTER_WRAP_KEY)
    return aesgcm.decrypt(nonce, ct, None)


# ---------- ROUTES ----------

@app.route("/wrap-key", methods=["POST"])
@require_auth
def wrap_key():
    body = request.json or {}
    raw_key_b64 = body.get("raw_key")
    filename = body.get("filename") or "file"
    size = body.get("size", 0)

    if not raw_key_b64:
        return jsonify({"error": "raw_key required"}), 400

    try:
        raw = base64.b64decode(raw_key_b64)
    except Exception as e:
        return jsonify({"error": "invalid raw_key b64", "details": str(e)}), 400

    wrapped = wrap_key_b64(raw)
    file_id = str(uuid.uuid4())
    owner = request.user.get("sub")
    storage_path = f"uploads/{owner}/{file_id}/{filename}"

    # we don't presign here as upload-direct will be used; keep presigned url generation for compatibility
    try:
        upload_url = s3.generate_presigned_url(
            "put_object",
            Params={"Bucket": S3_BUCKET, "Key": storage_path},
            ExpiresIn=3600
        )
    except Exception as e:
        upload_url = None
        print("wrap_key: presign failed:", e)

    FILES[file_id] = {
        "id": file_id,
        "owner": owner,
        "storage_path": storage_path,
        "filename": filename,
        "status": "uploading",
        "wrapped_key": wrapped,
        "size": size,
    }

    return jsonify({
        "wrapped_key_b64": wrapped,
        "file_id": file_id,
        "upload_url": upload_url,
        "storage_path": storage_path
    })


@app.route("/upload-direct", methods=["POST"])
@require_auth
def upload_direct():
    """
    Accept base64-encrypted bytes from the browser and store to S3/MinIO server-side,
    then mark the FILES entry available. Authenticated only.
    """
    try:
        body = request.json or {}
        file_id = body.get("file_id")
        storage_path = body.get("storage_path")
        cipher_b64 = body.get("cipher_b64")
        iv_b64 = body.get("iv")
        size = body.get("size")
        wrapped_key = body.get("wrapped_key")

        if not all([file_id, storage_path, cipher_b64]):
            return jsonify({"error": "file_id, storage_path, cipher_b64 required"}), 400

        cipher_bytes = base64.b64decode(cipher_b64)

        # Put object server-side
        s3.put_object(Bucket=S3_BUCKET, Key=storage_path, Body=cipher_bytes)

        owner = request.user.get("sub")
        meta = FILES.get(file_id)
        if meta:
            if meta.get("owner") != owner:
                return jsonify({"error": "forbidden - owner mismatch"}), 403
            meta.update({"status": "available", "iv": iv_b64, "size": size})
        else:
            FILES[file_id] = {
                "id": file_id,
                "owner": owner,
                "storage_path": storage_path,
                "filename": os.path.basename(storage_path),
                "status": "available",
                "wrapped_key": wrapped_key,
                "iv": iv_b64,
                "size": size
            }

        return jsonify({"ok": True})
    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": "upload_direct failed", "details": str(e)}), 500


@app.route("/upload-complete", methods=["POST"])
@require_auth
def upload_complete():
    body = request.json or {}
    file_id = body.get("file_id")
    storage_path = body.get("storage_path")
    iv = body.get("iv")
    size = body.get("size")

    meta = FILES.get(file_id)
    if not meta:
        return jsonify({"error": "file not found"}), 404

    if meta.get("owner") != request.user.get("sub"):
        return jsonify({"error": "not owner"}), 403

    try:
        head = s3.head_object(Bucket=S3_BUCKET, Key=storage_path)
        if size and int(head.get("ContentLength", 0)) != int(size):
            return jsonify({"error": "size mismatch"}), 400
    except Exception as e:
        print("upload-complete: head error:", e)
        return jsonify({"error": "not found in storage", "details": str(e)}), 400

    meta.update({"status": "available", "iv": iv, "size": size})
    return jsonify({"ok": True})


@app.route("/list-files")
@require_auth
def list_files():
    uid = request.user.get("sub")
    out = [
        {
            "id": f["id"],
            "filename": f["filename"],
            "storage_path": f["storage_path"]
        }
        for f in FILES.values()
        if f["owner"] == uid and f.get("status") == "available"
    ]
    return jsonify(out)


@app.route("/delete-file", methods=["POST"])
@require_auth
def delete_file():
    body = request.json or {}
    file_id = body.get("file_id")
    meta = FILES.get(file_id)

    if not meta:
        return jsonify({"error": "not found"}), 404
    if meta["owner"] != request.user.get("sub"):
        return jsonify({"error": "forbidden"}), 403

    try:
        s3.delete_object(Bucket=S3_BUCKET, Key=meta["storage_path"])
    except Exception as e:
        return jsonify({"error": "delete failed", "details": str(e)}), 500

    del FILES[file_id]
    return jsonify({"ok": True})


@app.route("/get-download-meta")
@require_auth
def get_download_meta():
    file_id = request.args.get("file_id")
    meta = FILES.get(file_id)
    if not meta or meta["owner"] != request.user.get("sub"):
        return jsonify({"error": "forbidden"}), 403

    return jsonify({
        "storage_path": meta["storage_path"],
        "iv": meta.get("iv"),
        "wrapped_key": meta.get("wrapped_key"),
        "filename": meta.get("filename")
    })


@app.route("/unwrap-key", methods=["POST"])
@require_auth
def unwrap_key():
    body = request.json or {}
    file_id = body.get("file_id")
    meta = FILES.get(file_id)
    if not meta or meta["owner"] != request.user.get("sub"):
        return jsonify({"error": "forbidden"}), 403

    try:
        raw = unwrap_key_b64(meta["wrapped_key"])
    except Exception as e:
        return jsonify({"error": "unwrap failed", "details": str(e)}), 500

    return jsonify({"raw_key_b64": base64.b64encode(raw).decode()})


@app.route("/get-download-url")
@require_auth
def get_download_url():
    """
    Kept for compatibility: returns a backend URL that the frontend can GET.
    The frontend should request this URL (which proxies/streams the object).
    """
    file_id = request.args.get("file_id")
    meta = FILES.get(file_id)
    if not meta or meta["owner"] != request.user.get("sub"):
        return jsonify({"error": "forbidden"}), 403

    # Return the backend streaming endpoint (frontend should fetch this)
    backend_url = f"http://localhost:5000/download-file?file_id={file_id}"
    return jsonify({"download_url": backend_url})


@app.route("/download-file")
@require_auth
def download_file():
    """
    Stream encrypted bytes from S3/MinIO and return them to the authenticated client.
    Client then unwraps key via /unwrap-key and decrypts locally.
    """
    file_id = request.args.get("file_id")
    meta = FILES.get(file_id)
    if not meta or meta["owner"] != request.user.get("sub"):
        return jsonify({"error": "forbidden"}), 403

    key = meta["storage_path"]
    try:
        obj = s3.get_object(Bucket=S3_BUCKET, Key=key)
        body = obj["Body"]  # StreamingBody
        content_length = obj.get("ContentLength")

        def generate():
            try:
                for chunk in iter(lambda: body.read(65536), b""):
                    yield chunk
            finally:
                try:
                    body.close()
                except Exception:
                    pass

        headers = {
            "Content-Disposition": f'attachment; filename="{meta.get("filename") or "download.bin"}"',
            "Content-Type": "application/octet-stream"
        }
        if content_length:
            headers["Content-Length"] = str(content_length)
        return Response(stream_with_context(generate()), headers=headers)
    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": "download failed", "details": str(e)}), 500


# ---------- BOOT ----------

if __name__ == "__main__":
    # Ensure bucket exists (best-effort)
    try:
        s3.head_bucket(Bucket=S3_BUCKET)
    except Exception as e:
        print("Bucket check failed, attempting create:", e)
        try:
            s3.create_bucket(Bucket=S3_BUCKET)
        except Exception as e2:
            print("Bucket create failed:", e2)
    print("Starting backend on 0.0.0.0:5000")
    app.run(host="0.0.0.0", port=5000, debug=False)
