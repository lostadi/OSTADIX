#!/usr/bin/env python3
"""Controller-side one-time provisioning and verified registration for Hosted V1."""
import argparse
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys

NAME = "iphone16pro"
HOST = NAME + ".local"
PORT = 7337

def issue(root, addresses):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID
    ips = [str(ipaddress.IPv4Address(ip)) for ip in addresses]
    if not ips:
        raise SystemExit("Provide at least one controller IPv4 address.")
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    start = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=10)
    def key():
        return ec.generate_private_key(ec.SECP256R1())
    def common(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    def private(k):
        return k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()
    authority = key()
    issuer = common("OSTADIX private phone pairing")
    def cert(subject, k, usage=None):
        ca = usage is None
        b = (x509.CertificateBuilder().subject_name(common(subject)).issuer_name(issuer)
             .public_key(k.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(start).not_valid_after(start + dt.timedelta(days=365))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), True)
             .add_extension(x509.KeyUsage(True,False,False,False,False,ca,ca,False,False),True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()),False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(authority.public_key()),False))
        if usage:
            b = b.add_extension(x509.ExtendedKeyUsage([usage]), False)
        if usage == EKU.SERVER_AUTH:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]),False)
        return b.sign(authority, hashes.SHA256()).public_bytes(ser.Encoding.PEM).decode()
    ca = cert("OSTADIX private phone pairing", authority)
    client, server = key(), key()
    client_cert = cert("OSTADIX controller", client, EKU.CLIENT_AUTH)
    device = {"ca.pem": ca, "client.pem": client_cert,
              "server.pem":cert(HOST, server, EKU.SERVER_AUTH),
              "key.pem":private(server), "allow.txt":"\n".join(ips)}
    for fn, data in [("client-key.pem", private(client)), ("client-cert.pem",client_cert),
                     ("ca.pem",ca), ("pair.json",json.dumps(device))]:
        (root/fn).write_text(data, encoding="ascii")
    # The private signing authority exists only during this process.
    print("One-time identity ready. Transfer only pair.json over the private setup channel.")

def register(root, ip):
    addr = ipaddress.IPv4Address(ip)
    nets = ("100.64.0.0/10","10.0.0.0/8","192.168.0.0/16","172.16.0.0/12")
    if not any(addr in ipaddress.IPv4Network(n) for n in nets):
        raise SystemExit("Expected the private IP shown by the phone.")
    endpoint = f"{addr}:{PORT}"
    dest = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home()/".config")/"ostadix"/"peers"/NAME
    files = ["ca.pem","client-cert.pem","client-key.pem"]
    if dest.is_symlink() or (dest.exists() and any((dest/n).is_symlink() or
            (dest/n).read_bytes() != (root/n).read_bytes() for n in files)):
        raise SystemExit("An unrelated identity already uses this node name.")
    result = subprocess.run(["octl","node","profile","--address",endpoint,"--server-name",HOST,
                            "--ca",str(root/files[0]),"--cert",str(root/files[1]),"--key",str(root/files[2]),
                            "--connect-timeout-seconds","5","--io-timeout-seconds","8"],
                            check=True,stdout=subprocess.PIPE,text=True,timeout=18)
    p = json.loads(result.stdout)
    if p.get("node_id") != NAME or p.get("max_source_bytes") != 16384 or "wasmi" not in p.get("execution_isolation",""):
        raise SystemExit("Verified endpoint has an unexpected mobile profile.")
    meta = dict(schema="ostadix.lan-peer/v1",node_id=NAME,server_name=HOST,address=endpoint,
                service_port=PORT,security_mode="paired-public-key",supports_v2=False)
    if not dest.exists():
        dest.mkdir(mode=0o700,parents=True,exist_ok=False)
        for n in files:
            with (dest/n).open("xb") as f:
                f.write((root/n).read_bytes())
    name = dest/("peer."+os.urandom(8).hex())
    with name.open("x") as f:
        json.dump(meta,f)
    name.replace(dest/"peer.json")
    print("Authenticated and registered",NAME,p["execution_isolation"])
    if root.resolve() != dest.resolve():
        for n in files + ["pair.json"]:
            (root/n).unlink(missing_ok=True)

if __name__ == "__main__":
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command",required=True)
    cmd = sub.add_parser("issue")
    cmd.add_argument("directory", type=Path)
    cmd.add_argument("controller_ips",nargs="+")
    cmd = sub.add_parser("register")
    cmd.add_argument("directory",type=Path)
    cmd.add_argument("phone_ip")
    args=ap.parse_args()
    if args.command=="issue":
        issue(args.directory,args.controller_ips)
    else:
        register(args.directory,args.phone_ip)
