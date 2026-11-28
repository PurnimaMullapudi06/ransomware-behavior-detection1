"""End-to-end verification of the APK upload, analyze, sample, and PDF report endpoints."""
import sys, os, json, urllib.request, urllib.error

BASE = "http://127.0.0.1:8000/api"

def post_multipart(url, fields=None, file_field=None):
    boundary = "TESTBOUNDARY99"
    parts = []
    for k, v in (fields or {}).items():
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
        )
    if file_field:
        field_name, filename, data = file_field
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n".encode() + data + b"\r\n"
        )
    parts.append(f"--{boundary}--\r\n".encode())
    body = b"".join(parts)
    req = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST"
    )
    res = urllib.request.urlopen(req, timeout=60)
    return json.loads(res.read())

# 1. Test real APK upload + analyze
apk_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "datasets", "raw", "samples", "Android_WannaLocker_Payload.apk"))
with open(apk_path, "rb") as f:
    apk_bytes = f.read()

up = post_multipart(f"{BASE}/apk/upload", file_field=("file", "Android_WannaLocker_Payload.apk", apk_bytes))
print("UPLOAD:", up["id"], up["filename"], up["file_size_bytes"])

an = post_multipart(f"{BASE}/apk/analyze", fields={"apk_id": str(up["id"]), "simulate_dynamic": "true"})
print("ANALYZE:", an["classification"], an["risk_score"], an["package_name"], "perms:", len(an["permissions"]), "apis:", len(an["sensitive_apis"]), "report:", an.get("report_uuid"))

# 2. Test sample endpoint
smp = post_multipart(f"{BASE}/apk/sample/police", fields={"simulate_dynamic": "true"})
print("SAMPLE POLICE:", smp["classification"], smp["risk_score"], smp["package_name"])

# 3. Test PDF download
pdf_res = urllib.request.urlopen(f"{BASE}/reports/download/{an['report_uuid']}", timeout=20)
pdf_data = pdf_res.read()
print("PDF:", pdf_res.status, pdf_res.headers.get("content-type"), "bytes:", len(pdf_data), "magic:", pdf_data[:4])
