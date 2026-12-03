import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

def arguments():
    parser=argparse.ArgumentParser(description="Regenerate the three synthetic checkpoint-tail seed files.")
    parser.add_argument("--node",type=Path,required=True,help="local Git repository containing the pinned node commit")
    parser.add_argument("--executor",type=Path,required=True,help="local Git repository containing the pinned executor commit")
    parser.add_argument("--companion",type=Path,required=True,help="companion Git repository containing the pinned exporter source")
    parser.add_argument("--go",type=Path,required=True,help="pinned Go 1.25.14 Darwin arm64 executable")
    parser.add_argument("--scratch",type=Path,required=True,help="an empty managed scratch directory")
    parser.add_argument("--out",type=Path,required=True,help="a new directory for the verified seed files")
    parser.add_argument("--module-proxy",default="https://proxy.golang.org")
    return parser.parse_args()


args=arguments()
config=json.loads(Path(__file__).with_name("checkpoint-tail-native-export-lock.json").read_bytes())
go=str(args.go.resolve(strict=True))
if hashlib.sha256(Path(go).read_bytes()).hexdigest()!=config["go_toolchain_sha256"]:
    raise ValueError("Go executable differs from the observed runtime")
node_repo,executor_repo,docs_repo=(str(folder.resolve(strict=True)) for folder in (args.node,args.executor,args.companion))
proxy=args.module_proxy
owned=args.scratch.resolve(strict=True)
if not owned.is_dir() or args.scratch.is_symlink() or any(owned.iterdir()):
    raise ValueError("Expected an empty regular scratch directory")
output_root=args.out.parent.resolve(strict=True)/args.out.name
if output_root.exists() or output_root.is_symlink():
    raise ValueError("The output directory already exists")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def emit(value):
    print(json.dumps(value,sort_keys=True),flush=True)

def git(repo,*args):
    return subprocess.check_output(["git","--no-replace-objects","-C",repo,*args],env={**os.environ,"GIT_NO_LAZY_FETCH":"1"})

def extract_tree(repo, revision, dest, max_files, max_bytes, paths=()):
    with subprocess.Popen(["git","--no-replace-objects","-C",repo,"archive",revision,*paths],
                          env={**os.environ,"GIT_NO_LAZY_FETCH":"1"},stdout=subprocess.PIPE) as archive:
        names = set()
        files = 0
        total = 0
        try:
            with tarfile.open(fileobj=archive.stdout,mode="r|") as tar:
                for entry in tar:
                    path=PurePosixPath(entry.name)
                    name=path.as_posix().casefold()
                    if path.is_absolute() or ".." in path.parts or not path.parts or name in names:
                        raise ValueError("Unexpected Git archive path")
                    names.add(name)
                    output=dest.joinpath(*path.parts)
                    if entry.isdir():
                        output.mkdir(parents=True,exist_ok=True)
                        continue
                    if not entry.isfile():
                        raise ValueError("The selected source tree contains a nonregular member")
                    files+=1
                    total+=entry.size
                    if files>max_files or total>max_bytes:
                        raise ValueError("Source archive exceeds its allocated bounds")
                    output.parent.mkdir(parents=True,exist_ok=True)
                    with tar.extractfile(entry) as data,output.open("xb") as handle:
                        shutil.copyfileobj(data,handle,1<<20)
            if archive.wait(timeout=15)!=0:
                raise ValueError("Cannot read the pinned Git archive")
        finally:
            if archive.poll() is None:
                archive.kill()
    return {"files":files,"bytes":total,"tree":git(repo,"rev-parse",revision+"^{tree}").decode().strip()}


def run_native(label,refs,work):
    node=work/"node"
    executor=work/"executor"
    docs=work/"docs"
    claim_path="research/proving/settlement-claim"
    for folder in (node,executor,docs,work/"tmp",work/"cache",work/"modules",work/"gopath",work/"fixtures"):
        folder.mkdir()
    inventories={
        "node":extract_tree(node_repo,refs["node"],node,600,16<<20),
        "executor":extract_tree(executor_repo,refs["executor"],executor,500,16<<20),
        "settlement_claim":extract_tree(docs_repo,refs["docs"],docs,40,3<<20,(claim_path,)),
    }
    if refs["trees"]!={name:inventories[name]["tree"] for name in inventories}:
        raise ValueError("A source tree differs from its pinned revision")
    target=executor/"plugins"/"wasm"
    overlays={}
    positive_hash=None
    for name in ("transition","sparse","admitted","batch"):
        path=f"research/proving/sp1-wasm/testdata/executor-{name}-parity-test.go"
        raw=git(docs_repo,"show",refs["docs"]+":"+path)
        if sha(raw)!=refs["overlay_sha256"][name] or len(raw)>512<<10:
            raise ValueError("An exporter file differs from its pin")
        if name=="batch":
            source=raw.decode()
            begin,cutoff,end=config["positive_test_source_offsets"]
            selected=source[begin:cutoff].rstrip().replace("TestR9ExportBatchClaims","TestCheckpointTailNativeSeedBundle",1)
            positive_hash=sha(selected.encode())
            source=source[:begin]+selected+"\n}\n"+source[end:]
            if re.search(r"\bbytes\.",source) is None:
                source=source.replace("\t\"bytes\"\n","",1)
            if "TestR9ExportBatchClaims(" in source:
                raise ValueError("The staged file still contains the unselected full exporter test")
            raw=source.encode()
        staged=target/f"proving_{name}_parity_test.go"
        if staged.exists():
            raise ValueError("Exporter test would replace an existing file")
        staged.write_bytes(raw)
        overlays[name]=sha(raw)
    if positive_hash!=config["positive_test_sha256"] or overlays!=config["staged_overlay_sha256"]:
        raise ValueError("Staged positive exporter differs from its verified source")
    env={k:os.environ[k] for k in ("PATH","HTTPS_PROXY","HTTP_PROXY","NO_PROXY","SSL_CERT_FILE","SSL_CERT_DIR") if k in os.environ}
    env.update(GOENV="off",GOWORK="off",GOTOOLCHAIN="local",GOTELEMETRY="off",GOOS="darwin",GOARCH="arm64",
        CGO_ENABLED="0",GOMAXPROCS="1",GOFLAGS="-modcacherw -p=1",GOROOT=str(Path(go).parent.parent),
        GOCACHE=str(work/"cache"),GOMODCACHE=str(work/"modules"),GOPATH=str(work/"gopath"),
        GOTMPDIR=str(work/"tmp"),TMPDIR=str(work/"tmp"),
        GOPROXY=proxy,GOSUMDB="sum.golang.org",ZENO_SP1_REPLAY_FIXTURES=str(work/"fixtures"))
    version=subprocess.check_output([go,"version"],env=env,text=True).strip()
    if version!="go version go1.25.14 darwin/arm64":
        raise ValueError("Unexpected pinned Go runtime")
    prefix="github.com/Zeno-L2/zeno-docs/research/proving/settlement-claim"
    info={"phase":"profile-start","profile":label,"toolchain":version,"trees":inventories,
          "overlay_sha256":overlays,"positive_test_sha256":positive_hash}
    emit(info)
    def complete(**outcome):
        emit({**outcome,"phase":"profile-result","profile":label})
        return outcome.get("status")=="MATCH"
    edit=subprocess.run([go,"mod","edit",f"-replace=github.com/zenon-network/go-zenon={node}",
                         f"-require={prefix}@v0.0.0",f"-replace={prefix}={docs/claim_path}"],cwd=executor,env=env,
                        stdout=sys.stderr)
    if edit.returncode:
        return complete(status="MODULE_EDIT_FAILED",module_edit_exit=edit.returncode)
    deps=subprocess.run([go,"list","-mod=mod","-deps","-test","./plugins/wasm"],cwd=executor,env=env,
                        stdout=subprocess.DEVNULL)
    if deps.returncode:
        return complete(status="DEPENDENCY_GRAPH_FAILED",graph_exit=deps.returncode,module_edit_exit=edit.returncode)
    args=["test","-json","-mod=readonly","-buildvcs=false","-trimpath","-count=1",
          "-run=^TestCheckpointTailNativeSeedBundle$","./plugins/wasm"]
    with subprocess.Popen([go,*args],cwd=executor,env=env,stdout=subprocess.PIPE) as process:
        try:
            log=process.stdout.read((192<<10)+1)
            if len(log)>192<<10:
                raise ValueError("Go test exceeded its declared output cap")
            code=process.wait(timeout=20)
        finally:
            if process.poll() is None:
                process.kill()
    sys.stdout.buffer.write(log)
    sys.stdout.buffer.flush()
    events=[json.loads(row) for row in log.splitlines()]
    counts={status:sum(row.get("Action")==status and "Test" in row for row in events)
            for status in ("pass","fail","skip")}
    result={"test_exit":code,"counts":counts,"test_stdout_sha256":sha(log),"test_stdout_bytes":len(log),
            "module_edit_exit":edit.returncode,"graph_exit":deps.returncode,"module_sha256":sha((executor/"go.mod").read_bytes()),
            "module_sum_sha256":sha((executor/"go.sum").read_bytes())}
    if code!=0 or counts!={"pass":1,"fail":0,"skip":0}:
        return complete(status="TEST_NOT_PASSED",**result)
    outputs={}
    artifacts={}
    for name in config["expected_seeds"]:
        file=work/"fixtures"/name
        info=file.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or not 0<info.st_size<=64<<10:
            raise ValueError("Expected a bounded regular fresh fixture")
        raw=file.read_bytes()
        outputs[name]={"bytes":len(raw),"sha256":sha(raw)}
        artifacts[name]=raw
    if outputs!=config["expected_seeds"]:
        return complete(status="SEEDS_DIFFER",outputs=outputs,**result)
    output_root.mkdir(mode=0o700)
    for name,raw in artifacts.items():
        with (output_root/name).open("xb") as file:
            file.write(raw)
    return complete(status="MATCH",outputs=outputs,**result)

passed=[]
for label,refs in config["profiles"].items():
    with tempfile.TemporaryDirectory(dir=owned,prefix=f"fresh-{label}-") as path:
        passed.append(run_native(label,refs,Path(path)))
sys.exit(int(not all(passed)))
