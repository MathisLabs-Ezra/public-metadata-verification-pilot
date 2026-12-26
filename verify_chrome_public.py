"""Public metadata only; fail closed. No package downloads or execution."""
import base64, datetime as dt, email.utils, gzip, hashlib, io, json, lzma
import os, pathlib, re, stat, subprocess, sys

PRIMARY = "EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796"
OBSOLETE = "4CCA1EAF950CEE4AB83976DCA040830F7FAC5991"
BASE = "https://dl.google.com/linux/"
REPO = "chrome/deb/dists/stable/"
INDEXES = ["main/binary-arm64/Packages.gz", "main/binary-arm64/Packages.xz",
           "main/binary-arm64/Packages"]
UTC = dt.timezone.utc
HEX = re.compile(r"[0-9a-f]{64}")
FPR = re.compile(r"[0-9A-F]{40}")

def need(ok, why):
    if not ok:
        raise ValueError(why)

def emit(event, **kw):
    print(json.dumps({"event": event, **kw}, sort_keys=True), flush=True)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def paragraphs(data):
    need(len(data) <= 2097152, "metadata size")
    result, fields, k = [], {}, None
    for line in data.decode("utf-8", "strict").splitlines():
        if not line.strip():
            if fields:
                result.append(fields)
            fields, k = {}, None
        elif line.startswith((" ", "\t")):
            need(k is not None, "orphan continuation")
            fields[k] += "\n" + line.strip()
        else:
            k, sep, v = line.partition(":")
            k = k.lower()
            need(sep and re.fullmatch(r"[a-z0-9-]+", k) and k not in fields, "invalid/duplicate field")
            fields[k] = v.strip()
    if fields:
        result.append(fields)
    return result

def date(s):
    d = email.utils.parsedate_to_datetime(s)
    need(d.tzinfo is not None, "date lacks timezone")
    return d.astimezone(UTC)

def release_pin(data, now):
    rows = paragraphs(data)
    need(len(rows)==1, "Release record count")
    r = rows[0]
    need(r.get("origin") in ("Google, Inc.", "Google LLC", "Google") and r.get("label")=="Google",
         "unexpected repository identity")
    need(r.get("suite")=="stable" and r.get("codename")=="stable", "unexpected suite")
    need("arm64" in r.get("architectures","").split() and "main" in r.get("components","").split(), "ARM64 main absent")
    age = now-date(r["date"])
    need(dt.timedelta(minutes=-5)<=age<=dt.timedelta(days=7), "Release freshness")
    if "valid-until" in r:
        need(now<=date(r["valid-until"]), "Release expired")
    entries = {}
    for line in r["sha256"].splitlines():
        if not line.strip():
            continue
        p = line.split()
        need(len(p)==3 and HEX.fullmatch(p[0]) and re.fullmatch(r"[0-9]+",p[1]) and p[2] not in entries, "invalid SHA256 row")
        entries[p[2]] = (p[0],int(p[1]))
    for path in INDEXES:
        if path in entries:
            digest, size = entries[path]
            need(0<size<=524288, "index size bound")
            byhash = r.get("acquire-by-hash","no")
            need(byhash in ("yes","no"), "unknown acquire-by-hash")
            return path,digest,size,byhash=="yes"
    raise ValueError("signed ARM64 index absent")

def checked_bytes(raw, digest, size):
    need(len(raw)==size and sha(raw)==digest, "signed index size/hash mismatch")
    return raw

def unpack(path, raw):
    if path.endswith(".gz"):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
            decoded = f.read(2097153)
    elif path.endswith(".xz"):
        with lzma.LZMAFile(io.BytesIO(raw)) as f:
            decoded = f.read(2097153)
    else:
        decoded=raw
    need(len(decoded)<=2097152, "decompressed index bound")
    return decoded

def package_pin(data):
    hits=[x for x in paragraphs(data) if x.get("package")=="google-chrome-stable"]
    need(len(hits)==1 and hits[0].get("architecture")=="arm64", "Chrome ARM64 record not unique")
    r=hits[0]
    v=r["version"]
    need(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+-[0-9]+",v), "unexpected package version")
    need(r["filename"]==f"pool/main/g/google-chrome-stable/google-chrome-stable_{v}_arm64.deb", "unexpected package path")
    need(HEX.fullmatch(r["sha256"]) and re.fullmatch(r"[0-9]+",r["size"]) and 0<int(r["size"])<=314572800, "invalid package pin")
    need(bool(r.get("depends")), "dependency metadata absent")
    return {k:r[k] for k in ("package","architecture","version","filename","sha256","size","depends")} | {"pre-depends":r.get("pre-depends","")}

def verify_status(rc, status, primary, signers, now):
    lines=[x.split() for x in status.splitlines() if x.startswith("[GNUPG:] ")]
    bad={"BADSIG","ERRSIG","NO_PUBKEY","EXPSIG","EXPKEYSIG","REVKEYSIG","KEYEXPIRED","SIGEXPIRED","KEYREVOKED","NODATA","FAILURE","ERROR"}
    valid=[x for x in lines if x[1]=="VALIDSIG"]
    need(rc==0 and len(valid)==1 and sum(x[1]=="GOODSIG" for x in lines)==1 and not any(x[1] in bad for x in lines), "signature status rejected")
    x=valid[0]
    need(len(x) in (11,12) and FPR.fullmatch(x[2]), "malformed signature status")
    need((x[11] if len(x)==12 else x[2])==primary and x[2] in signers, "wrong signing authority")
    need(x[9] in ("8","9","10"), "weak signature digest")
    age=now-dt.datetime.fromtimestamp(int(x[4]),UTC)
    need(dt.timedelta(minutes=-5)<=age<=dt.timedelta(days=7) and (x[5]=="0" or int(x[5])>now.timestamp()), "signature freshness")
    return x[2]

def negative(name, fn):
    try:
        fn()
    except (ValueError, KeyError) as e:
        emit("CONTROL_REJECTED", name=name, reason=str(e))
        return
    raise ValueError("negative control accepted: "+name)

def main():
    stage,state=map(pathlib.Path,sys.argv[1:3])
    runner_uid=int(sys.argv[3])
    now=dt.datetime.now(UTC)
    need(os.getuid()!=0 and os.getuid()!=runner_uid and os.geteuid()==os.getuid(), "incorrect privilege")
    need("NoNewPrivs:\t1" in pathlib.Path("/proc/self/status").read_text(), "no-new-privs absent")
    need(state.stat().st_uid==os.getuid() and stat.S_IMODE(state.stat().st_mode)==0o700, "state ownership")
    need(stage.stat().st_uid==runner_uid and stat.S_IMODE(stage.stat().st_mode)==0o555, "stage ownership")
    need(not os.access(stage,os.W_OK) and not os.access(__file__,os.W_OK), "writable reviewed code")
    need(sha(pathlib.Path("/usr/bin/gpg").read_bytes())==sys.argv[4], "GPG changed")
    emit("PUBLIC_SCOPE_PASS", uid=os.getuid(), network_isolation=False, utc=now.isoformat())
    def fetch(name, path, cap, allow404=False):
        p=state/name
        cmd=["/usr/bin/curl","-q","--noproxy","*","--proto","=https","--silent","--show-error","--fail","--connect-timeout","5","--max-time","15","--max-filesize",str(cap),"--retry","0","--output",str(p),"--write-out","%{http_code}","--",BASE+path]
        r=subprocess.run(cmd,capture_output=True,timeout=20)
        if allow404 and r.returncode==22 and r.stdout==b"404":
            emit("METADATA_NOT_FOUND",path=path)
            return None
        need(r.returncode==0 and r.stdout==b"200", "metadata HTTP failure: "+path)
        raw=p.read_bytes()
        need(0<len(raw)<=cap,"metadata response bound")
        emit("METADATA",name=name,path=path,size=len(raw),sha256=sha(raw))
        for i in range(0,len(raw),3072):
            emit("EVIDENCE_CHUNK",name=name,offset=i,b64=base64.b64encode(raw[i:i+3072]).decode())
        return raw
    def gpg(home,*args):
        r=subprocess.run(["/usr/bin/gpg","--no-options","--homedir",str(home),"--batch","--no-tty","--no-auto-key-retrieve","--status-fd","1",*args],
                         capture_output=True,timeout=20)
        status=r.stdout.decode("utf-8","replace")
        emit("GPG_RESULT",rc=r.returncode,stdout=status,stderr=r.stderr.decode("utf-8","replace"))
        return r.returncode,status
    key=fetch("key.asc","linux_signing_key.pub",131072)
    ring=state/"keys"; ring.mkdir(mode=0o700)
    empty=state/"empty"; empty.mkdir(mode=0o700)
    rc,listing=gpg(ring,"--with-colons","--show-keys",str(state/"key.asc"))
    need(rc==0,"key parse")
    def identities(listing):
        keys={}; current=None; pending=None
        for line in listing.splitlines():
            a=line.split(":")
            if a[0] in ("pub","sub"):
                need(len(a)>6,"malformed key record")
                pending=(a[0],a[1],a[6])
            elif a[0] in ("sec","ssb"):
                raise ValueError("secret key supplied")
            elif a[0]=="fpr" and pending:
                f=a[9]; need(FPR.fullmatch(f),"invalid key fingerprint")
                kind, validity, expires=pending; pending=None
                if kind=="pub":
                    current=f; need(current not in keys,"duplicate primary"); keys[current]={}
                need(current is not None,"orphan subkey")
                keys[current][f]=(validity,expires)
        return keys
    ids=identities(listing)
    need(PRIMARY in ids and set(ids)<= {PRIMARY,OBSOLETE},"unexpected primary key bundle")
    rc,_=gpg(ring,"--import",str(state/"key.asc")); need(rc==0,"key import")
    rc,listing=gpg(ring,"--with-colons","--fingerprint","--fingerprint","--list-keys")
    need(rc==0,"key listing")
    ids=identities(listing)
    need(PRIMARY in ids and set(ids)<= {PRIMARY,OBSOLETE},"imported primary mismatch")
    active={f for f,(v,e) in ids[PRIMARY].items() if v not in ("r","e","d","i") and (not e or int(e)>now.timestamp())}
    need(PRIMARY in active,"primary inactive")
    emit("AUTHORITY_KEY_PASS",primary=PRIMARY,active_signers=sorted(active))
    signed=fetch("InRelease",REPO+"InRelease",131072,True)
    if signed is None:
        raw=fetch("Release",REPO+"Release",131072)
        fetch("Release.gpg",REPO+"Release.gpg",32768)
        args=["--verify",str(state/"Release.gpg"),str(state/"Release")]
        altered_name="Release"
    else:
        args=["--output",str(state/"Release.clear"),"--decrypt",str(state/"InRelease")]
        altered_name="InRelease"
    rc,status=gpg(ring,*args)
    signer=verify_status(rc,status,PRIMARY,active,now)
    if signed is not None:
        raw=(state/"Release.clear").read_bytes()
    emit("SIGNATURE_PASS",signer=signer,primary=PRIMARY,release_sha256=sha(raw))
    negative("wrong_primary",lambda:verify_status(rc,status,OBSOLETE,active,now))
    unsigned=(state/altered_name).read_bytes()
    need(unsigned.count(b"Suite: stable")==1,"tamper control marker ambiguous")
    (state/"altered").write_bytes(unsigned.replace(b"Suite: stable",b"Suite: stablE",1))
    if signed is None:
        altered_args=["--verify",str(state/"Release.gpg"),str(state/"altered")]
        empty_args=args
    else:
        altered_args=["--output",str(state/"altered.clear"),"--decrypt",str(state/"altered")]
        empty_args=["--output",str(state/"empty.clear"),"--decrypt",str(state/"InRelease")]
    tr,ts=gpg(ring,*altered_args)
    need(tr!=0 and "[GNUPG:] BADSIG " in ts and "[GNUPG:] VALIDSIG " not in ts,"tampered Release not rejected as bad signature")
    emit("CONTROL_REJECTED",name="altered_release")
    er,es=gpg(empty,*empty_args)
    need(er!=0 and "[GNUPG:] NO_PUBKEY " in es and "[GNUPG:] VALIDSIG " not in es,"empty keyring negative failed")
    emit("CONTROL_REJECTED",name="empty_keyring")
    path,digest,size,byhash=release_pin(raw,now)
    urlpath=path.rsplit("/",1)[0]+"/by-hash/SHA256/"+digest if byhash else path
    emit("SIGNED_INDEX_PIN",path=path,digest=digest,size=size,by_hash=byhash)
    index=fetch("index",REPO+urlpath,size)
    checked_bytes(index,digest,size)
    negative("altered_index",lambda:checked_bytes(bytes([index[0]^1])+index[1:],digest,size))
    data=unpack(path,index)
    pin=package_pin(data)
    need(data.count(b"Architecture: arm64")>=1,"architecture control marker absent")
    synthetic=("\n".join(f"{k}: {v}" for k,v in pin.items() if k!="pre-depends")+"\n").encode()
    # Force wrong arch via parsed record, retaining original index as evidence.
    synthetic=synthetic.replace(b"architecture: arm64",b"architecture: amd64",1)
    negative("wrong_architecture",lambda:package_pin(synthetic))
    negative("duplicate_package",lambda:package_pin(data+b"\n\n"+data))
    emit("CHROME_PIN_REVIEW_PENDING",**pin)

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        emit("STOP",reason=str(e))
        sys.exit(1)
