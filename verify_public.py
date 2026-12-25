"""Public metadata only. Network-connected disposable runner; ordinary unprivileged account."""
import datetime as dt, email.utils, errno, hashlib, json, os, pathlib, re, pwd, grp
import stat, subprocess, sys, time, base64
MIB=1024*1024
CAP=254*MIB
ISO_NAME="ubuntu-24.04.5-live-server-arm64.iso"
ISO_SHA="f12484464c7d4d73e2167e0a7dbda1e669f8fae9bcf778dc0944937034b320cb"
CD_KEY="843938DF228D22F7B3742BC0D94AA3F0EFE21092"
ARCHIVE_KEY="F6ECB3762474EDA9D21B7022871920D1991BC93C"
PORTS="https://ports.ubuntu.com/ubuntu-ports/"
SUITES=("noble","noble-updates","noble-security")
COMPONENTS=("main","universe")
INPUT=None
ROOT=None
GPG=pathlib.Path("/usr/bin/gpg")
PRIOR_BYTES=584341
FILES={
"archive_public.asc":(4747,"85309b698b7bdac6f21de64aa1eaa998470bbd9c8c853ea274d0c27a95013210"),
"cd_public.asc":(64965,"337fa0013bb263aebcef98fa7b7af18e186d89565a5019f7295beb42ebee5290"),
"iso_SHA256SUMS":(5694,"f1a65b3e76fe1fab50373db6102412f282bbec87fcc4e49450144ac2466cb621"),
"iso_SHA256SUMS.gpg":(833,"94b60d45bb49b5d8474351228a56cddcf30778842d631146db2deb6585d3b11d"),
"noble-security_InRelease":(126127,"a99753e6a631b6de2ac039254720c74c9d292af9460bd6a5fe7c2a12b6d75aa9"),
"noble-updates_InRelease":(126125,"41b3fd829196f3fee684cc2689363336f3fec005190dc96807f97c40d784fcf5"),
"noble_InRelease":(255850,"cdb2f31d809f589719a53c6ad15f255b27569c4059542ada282aaa21b8e164b0"),
}
class GateError(Exception): pass
def need(x,r):
    if not x: raise GateError(r)
def now(): return dt.datetime.now(dt.timezone.utc)
def sha_bytes(b): return hashlib.sha256(b).hexdigest()
def sha_file(p): return sha_bytes(p.read_bytes())
def log(event,**fields):
    print(json.dumps(dict(event=event,utc=now().isoformat(),**fields),sort_keys=True),flush=True)
def parse_time(s):
 t=email.utils.parsedate_to_datetime(s)
 need(t is not None and t.tzinfo is not None,"DATE_NO_TIMEZONE")
 return t.astimezone(dt.timezone.utc)
def parse_release(b,suite,t):
 # ONLY invoked on successful signature-verified cleartext.
 need(len(b)<=2*MIB,"RELEASE_SIZE")
 fields={}; field=None
 for line in b.decode("utf-8","strict").splitlines():
  if not line: continue
  if line[0] in " \t":
   need(field is not None,"RELEASE_ORPHAN_CONTINUATION")
   fields[field]+="\n"+line.strip(); continue
  need(":" in line,"BAD_RELEASE_FIELD")
  field,val=line.split(":",1)
  need(re.fullmatch(r"[A-Za-z0-9-]+",field) and field not in fields,"DUPLICATE_OR_INVALID_RELEASE_FIELD")
  fields[field]=val.strip()
 need(fields.get("Origin")=="Ubuntu" and fields.get("Label")=="Ubuntu","ORIGIN_LABEL")
 need(fields.get("Suite")==suite and fields.get("Codename")=="noble","SUITE_CODENAME")
 need("arm64" in fields.get("Architectures","").split(),"ARCHITECTURE")
 need(set(COMPONENTS)<=set(fields.get("Components","").split()),"COMPONENTS")
 d=parse_time(fields["Date"])
 need(d<=t+dt.timedelta(seconds=10),"FUTURE_RELEASE")
 if "Valid-Until" in fields:
  vu=parse_time(fields["Valid-Until"]); need(d<=vu and t<=vu,"EXPIRED_RELEASE")
 elif suite=="noble":
  # immutable initial release only; mutable pockets must still be fresh
  need(dt.datetime(2024,4,1,tzinfo=dt.timezone.utc)<=d<dt.datetime(2024,5,1,tzinfo=dt.timezone.utc),"BASE_FRESHNESS_POLICY_UNKNOWN")
 if suite!="noble":
  need(t-d<=dt.timedelta(days=7),"STALE_MUTABLE_RELEASE")
 h={}
 for row in fields["SHA256"].splitlines():
  if not row.strip(): continue
  a=row.split()
  need(len(a)==3 and re.fullmatch(r"[0-9a-f]{64}",a[0]) and re.fullmatch(r"[0-9]+",a[1]),"RELEASE_HASH_RECORD")
  digest,length,path=a
  need(path not in h,"DUPLICATE_SIGNED_PATH")
  h[path]=(digest,int(length))
 result=[]
 for component in COMPONENTS:
  base=f"{component}/binary-arm64/Packages"
  chosen=next((x for x in (base+".xz",base+".gz") if x in h),None)
  need(chosen is not None,"MISSING_SIGNED_ARM64_INDEX")
  digest,size=h[chosen]
  need(0<size<64*MIB,"INDEX_SIZE_LIMIT")
  if fields.get("Acquire-By-Hash","").lower()=="yes":
   uri=PORTS+"dists/"+suite+"/"+chosen.rsplit("/",1)[0]+"/by-hash/SHA256/"+digest
  else: uri=PORTS+"dists/"+suite+"/"+chosen
  result.append(dict(name=suite+"_"+component+"_Packages"+pathlib.PurePosixPath(chosen).suffix,
    url=uri,path=chosen,sha256=digest,size=size,suite=suite,by_hash=fields.get("Acquire-By-Hash","").lower()=="yes"))
 return result,{"date":d.isoformat(),"valid_until":fields.get("Valid-Until"),"by_hash":fields.get("Acquire-By-Hash"),"policy":"fresh mutable <=7d; base immutable Apr 2024 if no expiry; reject future/expired"}
def verify_status(text,fingerprint,t=None):
 rows=[x.split() for x in text.splitlines() if x.startswith("[GNUPG:] ")]
 bad={"BADSIG","ERRSIG","NO_PUBKEY","EXPKEYSIG","EXPSIG","REVKEYSIG","KEYREVOKED","KEYEXPIRED","SIGEXPIRED","NODATA","FAILURE","ERROR"}
 need(not any(len(x)>1 and x[1] in bad for x in rows),"GPG_REJECT_STATUS")
 valid=[x for x in rows if len(x)>2 and x[1]=="VALIDSIG"]
 need(len(valid)==1 and valid[0][2]==fingerprint,"GPG_SIGNER_MISMATCH")
 need(len(valid[0])>=11 and valid[0][9] in ("8","9","10"),"GPG_WEAK_OR_UNKNOWN_DIGEST")
 t=t or now()
 need(re.fullmatch(r"[0-9]+",valid[0][4]) and re.fullmatch(r"[0-9]+",valid[0][5]),"GPG_SIGNATURE_TIME_FORMAT")
 created=dt.datetime.fromtimestamp(int(valid[0][4]),dt.timezone.utc)
 need(created<=t+dt.timedelta(seconds=10),"FUTURE_SIGNATURE")
 expire=int(valid[0][5])
 need(expire==0 or int(t.timestamp())<=expire,"EXPIRED_SIGNATURE")
 return valid[0][2]
def clock_gate():
    t=now()
    need(dt.datetime(2026,12,25,tzinfo=dt.timezone.utc)<=t<dt.datetime(2027,1,1,tzinfo=dt.timezone.utc),"ORIGINAL_WINDOW_EXPIRED")
    return t

def preflight(stage,runner_uid,expected_gpg,staged_bytes):
    clock_gate()
    account=pwd.getpwnam("nobody")
    need(account.pw_uid!=0 and account.pw_uid!=runner_uid and os.getresuid()==(account.pw_uid,)*3,"VERIFIER_UID")
    need(account.pw_gid!=0 and grp.getgrgid(account.pw_gid).gr_name=="nogroup","VERIFIER_GROUP")
    need(os.getresgid()==(account.pw_gid,)*3 and set(os.getgroups())<={account.pw_gid},"VERIFIER_GROUPS")
    need(set(os.environ)=={"PATH","HOME","LC_ALL"} and os.environ["HOME"]==str(ROOT)
         and os.environ["PATH"]=="/usr/bin:/bin" and os.environ["LC_ALL"]=="C","VERIFIER_ENV")
    status=dict(line.split(":",1) for line in pathlib.Path("/proc/self/status").read_text().splitlines() if ":" in line)
    for k in ("CapEff","CapPrm","CapAmb","CapInh"):
        need(int(status[k].strip(),16)==0,"NONZERO_CAPABILITY_"+k)
    need(status["NoNewPrivs"].strip()=="1","NO_NEW_PRIVILEGES")
    # A bounding set is not an effective capability. NoNewPrivs blocks gains through exec.
    # No namespace, process-visibility or network-denial claim is made.
    for p in (stage,INPUT):
        need(not p.is_symlink() and p.is_dir() and p.stat().st_uid==runner_uid
             and not os.access(p,os.W_OK),"STAGE_DIRECTORY_IDENTITY")
    need(not ROOT.is_symlink() and ROOT.is_dir() and ROOT.stat().st_uid==account.pw_uid
         and stat.S_IMODE(ROOT.stat().st_mode)==0o700 and not any(ROOT.iterdir()),"FRESH_PRIVATE_STATE")
    need(set(p.name for p in stage.iterdir())=={"verify_public.py","public"},"STAGE_SET")
    script=stage/"verify_public.py"
    need(not script.is_symlink() and script.is_file() and script.stat().st_uid==runner_uid
         and not os.access(script,os.W_OK),"SCRIPT_NOT_WRITABLE")
    need(set(p.name for p in INPUT.iterdir())==set(FILES),"INPUT_SET")
    for n,(size,h) in FILES.items():
        p=INPUT/n
        need(not p.is_symlink() and p.is_file() and p.stat().st_uid==runner_uid
             and p.stat().st_size==size and sha_file(p)==h and not os.access(p,os.W_OK),"INPUT_IDENTITY_"+n)
    need(sum(n for n,_ in FILES.values())==PRIOR_BYTES,"INPUT_COUNT")
    need(staged_bytes==PRIOR_BYTES+script.stat().st_size and staged_bytes<2*MIB,"STAGING_COUNT")
    need(GPG.is_file() and not GPG.is_symlink() and sha_file(GPG)==expected_gpg,"GPG_OUTER_INNER_IDENTITY")
    os.umask(0o077)
    with (ROOT/"positive-write").open("xb") as f:f.write(b"public-control")
    need((ROOT/"positive-write").read_bytes()==b"public-control","PRIVATE_WRITE_CONTROL")
    try:
        fd=os.open(INPUT/"iso_SHA256SUMS",os.O_WRONLY|os.O_APPEND)
    except OSError as e:
        need(e.errno in (errno.EACCES,errno.EPERM,errno.EROFS),"INPUT_DENIAL_UNEXPECTED_ERROR")
    else:
        os.close(fd)
        raise GateError("INPUT_WRITE_FALSE_PASS")
    log("PUBLIC_SCOPE_PASS",uid=os.getuid(),gid=os.getgid(),groups=os.getgroups(),no_new_privs=True,
        effective_permitted_ambient_inheritable="zero",bounding_set=status["CapBnd"].strip(),
        gpg_sha256=expected_gpg,public_input_bytes=PRIOR_BYTES,staged_bytes=staged_bytes,
        network="CONNECTED_NOT_ENFORCED_OFFLINE",input_write_denied=True,private_write_control="PASS")
def gpg_run(home,args,negative=None,show_status=True):
    clock_gate()
    base=[str(GPG),"--no-options","--homedir",str(home),"--batch","--no-tty","--no-auto-key-retrieve","--no-auto-key-import","--auto-key-locate","clear","--disable-dirmngr"]
    p=subprocess.run(base+args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,stdin=subprocess.DEVNULL,
                     timeout=30,env={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":str(ROOT)},close_fds=True)
    need(len(p.stdout)+len(p.stderr)<128*1024,"GPG_OUTPUT_CAP")
    status=p.stdout.decode("utf-8","strict")
    log("GPG_RESULT",operation=args[0],returncode=p.returncode,stdout_sha256=sha_bytes(p.stdout),
        stderr_sha256=sha_bytes(p.stderr),status=status if show_status else None,
        stderr=p.stderr.decode("utf-8","replace") if show_status else None)
    if negative is not None:
        tokens=[row.split()[1] for row in status.splitlines() if row.startswith("[GNUPG:] ") and len(row.split())>1]
        need(p.returncode!=0 and negative in tokens and "VALIDSIG" not in tokens,"NEGATIVE_CONTROL_NOT_REJECTED_AS_EXPECTED")
        log("NEGATIVE_CONTROL_PASS",required_status=negative)
    else:need(p.returncode==0,"GPG_FAILED")
    return status
def keyring(file,fingerprint,label):
    home=ROOT/label;home.mkdir(mode=0o700)
    data=file.read_bytes()
    need(data.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----") and data.count(b"-----BEGIN PGP ")==1,"PUBLIC_ARMOR_ONLY")
    packet_text=gpg_run(home,["--list-packets",str(file)],show_status=False)
    need(":public key packet:" in packet_text and ":secret key packet:" not in packet_text and ":secret sub key packet:" not in packet_text,"PUBLIC_PACKETS_ONLY")
    gpg_run(home,["--import",str(file)])
    listing=gpg_run(home,["--with-colons","--fingerprint","--list-keys"])
    primary=[];pending=False
    for line in listing.splitlines():
        a=line.split(":")
        if a[0]=="pub":pending=True
        elif a[0]=="fpr" and pending:primary.append(a[9]);pending=False
    need(primary==[fingerprint],"PUBLIC_KEY_PRIMARY_MISMATCH")
    log("KEYRING_PASS",fingerprint=fingerprint)
    return home
def main():
    global INPUT,ROOT
    need(len(sys.argv)==6,"ARGUMENTS")
    stage,ROOT,runner_uid,expected_gpg,staged_bytes=pathlib.Path(sys.argv[1]),pathlib.Path(sys.argv[2]),int(sys.argv[3]),sys.argv[4],int(sys.argv[5])
    need(stage.parent==pathlib.Path("/tmp") and re.fullmatch(r"public-metadata-stage\.[A-Za-z0-9]{8}",stage.name) is not None,"STAGE_PATH")
    need(ROOT.parent==pathlib.Path("/tmp") and re.fullmatch(r"public-metadata-state\.[A-Za-z0-9]{8}",ROOT.name) is not None,"STATE_PATH")
    INPUT=stage/"public"
    need(re.fullmatch(r"[0-9a-f]{64}",expected_gpg) is not None,"GPG_HASH_FORMAT")
    preflight(stage,runner_uid,expected_gpg,staged_bytes)
    # No GnuPG call before the approved public-scope and privilege gate.
    cd=keyring(INPUT/"cd_public.asc",CD_KEY,"cd_keyring")
    archive=keyring(INPUT/"archive_public.asc",ARCHIVE_KEY,"archive_keyring")
    sig=gpg_run(cd,["--status-fd","1","--verify",str(INPUT/"iso_SHA256SUMS.gpg"),str(INPUT/"iso_SHA256SUMS")])
    verify_status(sig,CD_KEY)
    matches=[]
    for ln in (INPUT/"iso_SHA256SUMS").read_text("ascii").splitlines():
        parts=ln.split(maxsplit=1)
        if len(parts)==2 and parts[1].lstrip("* ")==ISO_NAME:matches.append(parts[0])
    need(matches==[ISO_SHA],"SIGNED_ISO_PIN_MISMATCH")
    try:verify_status(sig,ARCHIVE_KEY)
    except GateError as e:need(str(e)=="GPG_SIGNER_MISMATCH","WRONG_SIGNER_CONTROL_UNEXPECTED_FAILURE")
    else:raise GateError("WRONG_SIGNER_FALSE_PASS")
    log("WRONG_SIGNER_CONTROL_PASS")
    bad=ROOT/"altered_SHA256SUMS"
    bad.write_bytes((INPUT/"iso_SHA256SUMS").read_bytes()+b"PUBLIC NEGATIVE CONTROL\n")
    gpg_run(cd,["--status-fd","1","--verify",str(INPUT/"iso_SHA256SUMS.gpg"),str(bad)],negative="BADSIG")
    # NO_PUBKEY commonly returns 2; below use explicit missing-key semantic check, not generic fail.
    verify_missing_key(archive,INPUT/"iso_SHA256SUMS.gpg",INPUT/"iso_SHA256SUMS")
    indexes=[];releases={};positive=[(sig,CD_KEY)]
    for suite in SUITES:
        inp=INPUT/(suite+"_InRelease");plain=ROOT/(suite+"_Release_verified.txt")
        need(inp.read_bytes().startswith(b"-----BEGIN PGP SIGNED MESSAGE-----"),"INRELEASE_NOT_CLEARSIGNED")
        s=gpg_run(archive,["--status-fd","1","--output",str(plain),"--decrypt",str(inp)])
        verify_status(s,ARCHIVE_KEY);positive.append((s,ARCHIVE_KEY))
        entries,check=parse_release(plain.read_bytes(),suite,now())
        indexes.extend(entries);releases[suite]=check
    original=(INPUT/"noble_InRelease").read_bytes()
    need(original.count(b"Origin: Ubuntu")==1,"NEGATIVE_RELEASE_MUTATION_AMBIGUOUS")
    altered=ROOT/"altered_InRelease";altered.write_bytes(original.replace(b"Origin: Ubuntu",b"Origin: Public-Control",1))
    gpg_run(archive,["--status-fd","1","--output",str(ROOT/"altered_release_output"),"--decrypt",str(altered)],negative="BADSIG")
    need(len(indexes)==6 and sum(e["size"] for e in indexes)<CAP-PRIOR_BYTES-staged_bytes,"BULK_PLAN_CAP")
    for s,signer in positive:verify_status(s,signer,clock_gate())
    rechecked=[]
    for suite in SUITES:
        plain=ROOT/(suite+"_Release_verified.txt");b=plain.read_bytes()
        entries,_=parse_release(b,suite,clock_gate());rechecked.extend(entries)
        # Recoverable, bounded, public-only signed cleartext via numbered log records.
        log("VERIFIED_CLEARTEXT",suite=suite,bytes=len(b),sha256=sha_bytes(b),chunks=(len(b)+3071)//3072)
        for i in range(0,len(b),3072):log("CLEARTEXT_CHUNK",suite=suite,index=i//3072,data=base64.b64encode(b[i:i+3072]).decode("ascii"))
    need(rechecked==indexes,"SIGNED_PLAN_CHANGED")
    for n,(size,h) in FILES.items():need((INPUT/n).stat().st_size==size and sha_file(INPUT/n)==h,"INPUT_POSTIMAGE")
    log("TRUST_VERIFIED_REVIEW_PENDING",iso_name=ISO_NAME,iso_signed_pin=ISO_SHA,iso_payload="NOT_ACQUIRED",
        signed_index_plan=indexes,release_checks=releases,altered_iso_sha256=sha_file(bad),altered_release_sha256=sha_file(altered),
        controls=["wrong_signer","wrong_keyring","altered_iso","altered_inrelease"],input_postimage="MATCH",
        product="NOT_TESTED",provisioning="HOLD",network_bytes_public_staging=staged_bytes,network_isolation="NOT_ENFORCED")
def verify_missing_key(home,sig,data):
    # The original semantic test requires NO_PUBKEY, nonzero, and absence of VALIDSIG.
    # GnuPG's conventional missing-public-key failure may be exit 2, not 1.
    gpg_run(home,["--status-fd","1","--verify",str(sig),str(data)],negative="NO_PUBKEY")
if __name__=="__main__":
    try:main()
    except GateError as e:
        log("STOP",reason=str(e));sys.exit(1)
    except Exception as e:
        log("STOP",reason="UNEXPECTED_"+type(e).__name__);sys.exit(1)
