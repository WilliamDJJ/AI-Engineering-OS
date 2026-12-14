// Native, pre-interpreter boundary. Expected descriptor is selected by the external build/review.
import Foundation
import CommonCrypto
import Darwin

enum PrestartFailure: String, Error {
    case selection = "REVIEWED_INSTALLATION_REQUIRED", binding = "INSTALLATION_BINDING_CHANGED"
    case inventory = "RUNTIME_INVENTORY_CHANGED", unsafe = "UNSAFE_RUNTIME_OBJECT"
    case changed = "RUNTIME_CHANGED_DURING_READ", timeout = "PRESTART_TIMEOUT"
}
struct PrestartNode {
    let kind:String, path:String, value:String
    let mode:UInt16, id:String
}
enum NativePrestart {
    static var descriptorPath = ""
    static let descriptorSHA = "@DESCRIPTOR_SHA@"
    static var interpreterPath = ""
    static var entryPath = ""
    static let uid:uid_t = @OWNER_UID@
    static func now() -> Double {
        var info=mach_timebase_info_data_t();mach_timebase_info(&info)
        return Double(mach_absolute_time()) * Double(info.numer) / Double(info.denom) / 1e9
    }
    static var deadline=0.0
    static var total=0
    static func poll() throws { if now() >= deadline { throw PrestartFailure.timeout } }
    static func stable(_ a:stat,_ b:stat) -> Bool {
        a.st_dev==b.st_dev && a.st_ino==b.st_ino && a.st_mode==b.st_mode &&
        a.st_uid==b.st_uid && a.st_nlink==b.st_nlink && a.st_size==b.st_size &&
        a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec &&
        a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec && a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec
    }
    // Use one ASCII encoding for the same hexadecimal byte representation in every descriptor format.
    static func lowerHex(_ bytes: Data) -> String {
        let digits = Array("0123456789abcdef".utf8)
        var result = [UInt8]()
        result.reserveCapacity(bytes.count * 2)
        for byte in bytes {
            result.append(digits[Int(byte >> 4)])
            result.append(digits[Int(byte & 15)])
        }
        return String(decoding: result, as: UTF8.self)
    }
    static func identity(_ fd:Int32,_ path:String) throws -> String {
        var attrs=attrlist();attrs.bitmapcount=5;attrs.volattr=0x80060000
        var vol=[UInt8](repeating:0,count:52)
        guard fgetattrlist(fd,&attrs,&vol,vol.count,0x200)==0 else {throw PrestartFailure.unsafe}
        let data=Data(vol)
        let len=data.withUnsafeBytes{$0.loadUnaligned(as:UInt32.self)}
        let caps=data.withUnsafeBytes{$0.loadUnaligned(fromByteOffset:4,as:UInt32.self)}
        let valid=data.withUnsafeBytes{$0.loadUnaligned(fromByteOffset:20,as:UInt32.self)}
        guard len==52, caps & valid & 0x00020001 == 0x00020001 else {throw PrestartFailure.unsafe}
        var common=attrlist();common.bitmapcount=5;common.commonattr=0x02000200
        var raw=[UInt8](repeating:0,count:28)
        guard fgetattrlist(fd,&common,&raw,raw.count,0x200)==0 else {throw PrestartFailure.unsafe}
        let c=Data(raw)
        guard c.withUnsafeBytes({$0.loadUnaligned(as:UInt32.self)})==28 else {throw PrestartFailure.unsafe}
        let sec=c.withUnsafeBytes{$0.loadUnaligned(fromByteOffset:4,as:Int64.self)}
        let nsec=c.withUnsafeBytes{$0.loadUnaligned(fromByteOffset:12,as:Int64.self)}
        let file=c.withUnsafeBytes{$0.loadUnaligned(fromByteOffset:20,as:UInt64.self)}
        var st=stat();var fs=statfs();var kernel=[CChar](repeating:0,count:1024)
        guard fstat(fd,&st)==0,fstatfs(fd,&fs)==0,fcntl(fd,F_GETPATH,&kernel)==0,
              String(cString:kernel)==path,UInt64(st.st_ino)==file else {throw PrestartFailure.changed}
        let type=withUnsafePointer(to:&fs.f_fstypename) { p in p.withMemoryRebound(to:CChar.self,capacity:16){String(cString:$0)} }
        guard type=="apfs" else {throw PrestartFailure.unsafe}
        let volume=lowerHex(Data(vol[36..<52]))
        guard volume != String(repeating:"0",count:32) else {throw PrestartFailure.unsafe}
        return "\(volume):\(file):\(sec):\(nsec)"
    }
    static func safe(_ st:stat,kind:String) throws {
        let type=st.st_mode&S_IFMT
        guard st.st_uid==uid,uid==getuid(),st.st_mode&0o022==0,
              (kind=="d" && type==S_IFDIR || kind=="f" && type==S_IFREG && st.st_nlink==1) else {throw PrestartFailure.unsafe}
    }
    static func canonical(_ path:String) throws {
        guard path.hasPrefix("/"),path.utf8.count<=4096,
              URL(fileURLWithPath:path).standardizedFileURL.path==path,
              URL(fileURLWithPath:path).resolvingSymlinksInPath().path==path else {throw PrestartFailure.unsafe}
        // Every ancestor is opened without following an alias.
        var fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);guard fd>=0 else {throw PrestartFailure.unsafe}
        defer{close(fd)}
        for part in path.split(separator:"/").dropLast() {
            try poll();let next=openat(fd,String(part),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
            guard next>=0 else {throw PrestartFailure.unsafe};close(fd);fd=next
        }
    }
    static func hash(_ fd:Int32,limit:Int) throws -> (String,Data) {
        var context = CC_SHA256_CTX()
        guard CC_SHA256_Init(&context) == 1 else { throw PrestartFailure.changed }
        var buffer=[UInt8](repeating:0,count:65536),count=0;var captured=Data()
        while true {
            try poll();let n=read(fd,&buffer,buffer.count)
            if n==0 {break};guard n>0 else {throw PrestartFailure.changed}
            count+=n;total+=n
            guard count<=limit,total<=512_000_000 else {throw PrestartFailure.unsafe}
            let bytes=Data(buffer.prefix(n))
            let updated = bytes.withUnsafeBytes {
                CC_SHA256_Update(&context, $0.baseAddress, CC_LONG($0.count))
            }
            guard updated == 1 else { throw PrestartFailure.changed }
            if limit<=4_000_000 {captured.append(bytes)}
        }
        try poll()
        var digest = [UInt8](repeating:0, count:Int(CC_SHA256_DIGEST_LENGTH))
        guard CC_SHA256_Final(&digest, &context) == 1 else { throw PrestartFailure.changed }
        return (lowerHex(Data(digest)),captured)
    }
    static func descriptor(_ selected:String) throws -> Data {
        guard selected==descriptorPath else {throw PrestartFailure.selection};try canonical(selected)
        let fd=open(selected,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);guard fd>=0 else {throw PrestartFailure.selection};defer{close(fd)}
        var a=stat(),b=stat(),c=stat();guard fstat(fd,&a)==0 else {throw PrestartFailure.unsafe};try safe(a,kind:"f")
        let (digest,raw)=try hash(fd,limit:4_000_000)
        guard fstat(fd,&b)==0,lstat(selected,&c)==0,stable(a,b),stable(b,c) else {throw PrestartFailure.changed}
        guard digest==descriptorSHA else {throw PrestartFailure.binding}
        return raw
    }
    static func decode(_ value:String) throws -> String {
        guard let d=Data(base64Encoded:value),d.base64EncodedString()==value,
              let s=String(data:d,encoding:.utf8),!s.contains("\0"),!s.contains("\n"),s.utf8.count<=4096 else {throw PrestartFailure.binding}
        return s
    }
    static func names(_ fd:Int32) throws -> [String] {
        let copied=dup(fd);guard copied>=0 else {throw PrestartFailure.unsafe}
        guard let dir=fdopendir(copied) else {close(copied);throw PrestartFailure.unsafe};defer{closedir(dir)}
        rewinddir(dir)
        var result=[String]()
        while true {
            try poll();errno=0
            guard let ent=readdir(dir) else {guard errno==0 else {throw PrestartFailure.changed};break}
            let s=withUnsafePointer(to:&ent.pointee.d_name){$0.withMemoryRebound(to:CChar.self,capacity:1024){String(cString:$0)}}
            if s=="." || s==".." {continue}
            guard result.count<10000,!s.contains("/"),!s.contains("\0") else {throw PrestartFailure.unsafe};result.append(s)
        }
        guard Set(result).count==result.count else {throw PrestartFailure.changed};return result.sorted()
    }
    static func walk(_ fd:Int32,_ path:String,_ rel:String,_ expected:[String:PrestartNode],_ seen:inout Set<String>) throws {
        try poll();var a=stat(),b=stat();guard fstat(fd,&a)==0,let node=expected[rel] else {throw PrestartFailure.inventory}
        try safe(a,kind:node.kind);guard UInt16(a.st_mode&0o777)==node.mode,try identity(fd,path)==node.id else {throw PrestartFailure.changed}
        guard seen.insert(rel).inserted else {throw PrestartFailure.inventory}
        if node.kind=="f" {
            let (digest,_)=try hash(fd,limit:100_000_000);guard digest==node.value else {throw PrestartFailure.inventory}
        } else {
            let before=try names(fd)
            for name in before {
                try poll();let r=rel.isEmpty ? name : rel+"/"+name;let p=path+"/"+name
                guard let child=expected[r] else {throw PrestartFailure.inventory}
                if child.kind=="l" {
                    var st=stat(),end=stat();guard fstatat(fd,name,&st,AT_SYMLINK_NOFOLLOW)==0,st.st_mode&S_IFMT==S_IFLNK,st.st_uid==uid,st.st_nlink==1 else {throw PrestartFailure.unsafe}
                    var link=[UInt8](repeating:0,count:4097);let n=readlinkat(fd,name,&link,4096)
                    guard n>0,n<4096,let target=String(bytes:link.prefix(n),encoding:.utf8),target==child.value,
                          !target.hasPrefix("/"),URL(fileURLWithPath:p).resolvingSymlinksInPath().path.hasPrefix(expected[""]!.value+"/"),
                          fstatat(fd,name,&end,AT_SYMLINK_NOFOLLOW)==0,stable(st,end) else {throw PrestartFailure.unsafe}
                    guard seen.insert(r).inserted else {throw PrestartFailure.inventory}
                } else {
                    let childfd=openat(fd,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK|(child.kind=="d" ? O_DIRECTORY:0))
                    guard childfd>=0 else {throw PrestartFailure.unsafe}
                    do {try walk(childfd,p,r,expected,&seen);var current=stat(),held=stat()
                        guard fstat(childfd,&held)==0,fstatat(fd,name,&current,AT_SYMLINK_NOFOLLOW)==0,stable(held,current) else {throw PrestartFailure.changed}
                    } catch {close(childfd);throw error};close(childfd)
                }
            }
            guard try names(fd)==before else {throw PrestartFailure.changed}
        }
        guard fstat(fd,&b)==0,stable(a,b) else {throw PrestartFailure.changed}
    }
    // Descriptors 3 and 4 share the ordered root, volume and identity fields.
    // Expected bytes remain bound by descriptorSHA; this parser grants no authority.
    static func compact(_ lines:[Substring], parentPaths:Bool) throws -> ([String:[String:PrestartNode]],[String:String],[String:String]) {
        let roleOrder=["runtime","install"],anchorOrder=["runtime_manifest","wheel","recipe"]
        var roles=[String:String](),anchors=[String:String](),volumes=[String]()
        var roots=[String:[String:PrestartNode]](),count=0,phase=0,previousRole = -1,previousRel="",usedVolumes=[Int]()
        var directories = [Int:(role:String,path:String)]()
        for line in lines.dropFirst() {
            try poll();let c=line.split(separator:"\t",omittingEmptySubsequences:false).map(String.init)
            if c.first=="anchor" {
                guard phase==0,c.count==3,anchors.count<3,c[1]==anchorOrder[anchors.count],
                      c[2].count==64,c[2].allSatisfy({("0"..."9").contains(String($0)) || ("a"..."f").contains(String($0))}) else {throw PrestartFailure.binding}
                anchors[c[1]]=c[2];continue
            }
            if c.first=="root" {
                guard phase<=1,anchors.count==3,c.count==3,roles.count<2,c[1]==roleOrder[roles.count] else {throw PrestartFailure.binding}
                phase=1;let path=try decode(c[2])
                let parts = path.dropFirst().split(separator:"/",omittingEmptySubsequences:false)
                guard path.hasPrefix("/"),path.count>1,!path.contains("\t"),!path.contains("\r"),
                      parts.allSatisfy({!$0.isEmpty && $0 != "." && $0 != ".."}),
                      !roles.values.contains(where:{$0 == path || $0.hasPrefix(path+"/") || path.hasPrefix($0+"/")})
                else {throw PrestartFailure.binding}
                roles[c[1]]=path;roots[path]=[:];continue
            }
            if c.first=="volume" {
                guard phase<=2,roles.count==2,c.count==3,c[1]==String(volumes.count),volumes.count<2,
                      c[2].count==32,c[2] != String(repeating:"0",count:32),
                      c[2].allSatisfy({("0"..."9").contains(String($0)) || ("a"..."f").contains(String($0))}),
                      !volumes.contains(c[2]) else {throw PrestartFailure.binding}
                phase=2;volumes.append(c[2]);continue
            }
            phase=3
            guard c.count==8,c[0]=="node",c[1]==String(count),count<10000,
                  let role=roleOrder.firstIndex(of:c[2]),let root=roles[c[2]],["d","f"].contains(c[3]),
                  !volumes.isEmpty,let mode=UInt16(c[6],radix:8),String(mode,radix:8)==c[6],
                  (c[3]=="d" ? mode==0o700 : [UInt16(0o644),UInt16(0o755)].contains(mode)) else {throw PrestartFailure.binding}
            let rel:String
            if !parentPaths {
                rel = try decode(c[4])
            } else if c[4] == "-" {
                rel = ""
            } else {
                let fields = c[4].split(separator:":",maxSplits:1,omittingEmptySubsequences:false)
                guard fields.count == 2, let id = Int(fields[0]), String(id) == String(fields[0]),
                      let parent = directories[id], parent.role == c[2] else {throw PrestartFailure.binding}
                let leaf = try decode(String(fields[1]))
                guard !leaf.isEmpty, leaf != ".", leaf != "..", !leaf.contains("/"),
                      leaf.utf8.count <= 255 else {throw PrestartFailure.binding}
                rel = parent.path.isEmpty ? leaf : parent.path + "/" + leaf
            }
            guard rel.utf8.count<=1024,!rel.hasPrefix("/"),!rel.contains("\\"),!rel.contains("\t"),!rel.contains("\r"),
                  rel.isEmpty || !rel.split(separator:"/",omittingEmptySubsequences:false).contains(where:{$0.isEmpty || $0=="." || $0==".." || $0.utf8.count>255}),
                  roots[root]![rel]==nil,
                  role>previousRole || role==previousRole && Array(previousRel.utf8).lexicographicallyPrecedes(Array(rel.utf8)) else {throw PrestartFailure.binding}
            let id=c[7].split(separator:":",omittingEmptySubsequences:false).map(String.init)
            guard id.count==4,let vi=Int(id[0]),vi>=0,vi<volumes.count,String(vi)==id[0],
                  let file=UInt64(id[1]),String(file)==id[1],let sec=UInt64(id[2]),sec<=UInt64(Int64.max),String(sec)==id[2],
                  let ns=UInt32(id[3]),ns<1_000_000_000,String(ns)==id[3] else {throw PrestartFailure.binding}
            if !usedVolumes.contains(vi) {guard vi==usedVolumes.count else {throw PrestartFailure.binding};usedVolumes.append(vi)}
            let value:String
            if c[3]=="f" {
                guard let hash=Data(base64Encoded:c[5]),hash.count==32,hash.base64EncodedString()==c[5] else {throw PrestartFailure.binding}
                value=lowerHex(hash)
            } else {
                guard c[5].isEmpty else {throw PrestartFailure.binding};value=rel.isEmpty ? root : ""
            }
            roots[root]![rel]=PrestartNode(kind:c[3],path:rel,value:value,mode:mode,id:volumes[vi]+":"+id.dropFirst().joined(separator:":"))
            if parentPaths && c[3]=="d" {directories[count]=(role:c[2],path:rel)}
            previousRole=role;previousRel=rel;count+=1
        }
        guard anchors.count==3,roles.count==2,count>0,!volumes.isEmpty,usedVolumes.count==volumes.count else {throw PrestartFailure.binding}
        for root in roots.keys {
            guard let top=roots[root]![""],top.kind=="d" else {throw PrestartFailure.binding}
            for (rel,node) in roots[root]! {
                guard node.id.split(separator:":").first==top.id.split(separator:":").first else {throw PrestartFailure.binding}
                if !rel.isEmpty {
                    let parent=rel.split(separator:"/").dropLast().joined(separator:"/")
                    guard roots[root]![parent]?.kind=="d" else {throw PrestartFailure.binding}
                }
            }
        }
        return (roots,anchors,roles)
    }
    static func verify(_ raw:Data) throws -> [String] {
        guard let text=String(data:raw,encoding:.utf8),text.hasSuffix("\n") else {throw PrestartFailure.binding}
        let lines=text.split(separator:"\n",omittingEmptySubsequences:false).dropLast()
        guard lines.count<=15000,let format=lines.first,["AIEB-NATIVE-PRESTART-1","AIEB-NATIVE-PRESTART-2","AIEB-NATIVE-PRESTART-3","AIEB-NATIVE-PRESTART-4"].contains(format) else {throw PrestartFailure.binding}
        let anchorNames = format=="AIEB-NATIVE-PRESTART-1" ? ["archive","wheel","recipe"] : ["runtime_manifest","wheel","recipe"]
        var roots=[String:[String:PrestartNode]]();var anchors=[String:String]();var roles=[String:String]()
        if format=="AIEB-NATIVE-PRESTART-3" || format=="AIEB-NATIVE-PRESTART-4" {
            guard raw.count<=131072 else {throw PrestartFailure.binding}
            (roots,anchors,roles)=try compact(Array(lines),parentPaths:format=="AIEB-NATIVE-PRESTART-4")
        } else {
        for line in lines.dropFirst() {
            try poll();let c=line.split(separator:"\t",omittingEmptySubsequences:false).map(String.init)
            if c.first=="root" {
                guard c.count==3,["runtime","install"].contains(c[1]),roles[c[1]]==nil else {throw PrestartFailure.binding}
                roles[c[1]]=try decode(c[2]);continue
            }
            if c.first=="anchor" {
                guard c.count==3,anchorNames.contains(c[1]),c[2].count==64,c[2].allSatisfy({$0.isHexDigit}),anchors[c[1]]==nil else {throw PrestartFailure.binding}
                anchors[c[1]]=c[2];continue
            }
            guard c.count==7,c[0]=="node",["d","f","l"].contains(c[2]),let mode=UInt16(c[5],radix:8),mode<=0o777 else {throw PrestartFailure.binding}
            let root=try decode(c[1]),rel=try decode(c[3]),value=try decode(c[4])
            guard !rel.hasPrefix("/"),!rel.split(separator:"/",omittingEmptySubsequences:false).contains(where:{$0=="." || $0==".."}),rel.isEmpty || !rel.contains("//") else {throw PrestartFailure.binding}
            if roots[root]==nil {roots[root]=[:]}
            guard roots[root]![rel]==nil else {throw PrestartFailure.binding}
            roots[root]![rel]=PrestartNode(kind:c[2],path:rel,value:value,mode:mode,id:c[6])
        }
        }
        guard anchors.count==3,roots.count==2,roles.count==2,Set(roots.keys)==Set(roles.values) else {throw PrestartFailure.binding}
        interpreterPath=roles["install"]!+"/bin/python3.12"
        entryPath=roles["install"]!+"/lib/python3.12/site-packages/bridge/mac_local/data/entry/bootstrap.py"
        let paths=roots.keys.sorted();guard !paths[1].hasPrefix(paths[0]+"/") else {throw PrestartFailure.binding}
        guard paths.contains(where:{interpreterPath.hasPrefix($0+"/")}),paths.contains(where:{entryPath.hasPrefix($0+"/")}) else {throw PrestartFailure.binding}
        for path in paths {
            try canonical(path);guard let root=roots[path]![""],root.kind=="d",root.value==path,path.split(separator:"/").count>=4 else {throw PrestartFailure.binding}
            let fd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);guard fd>=0 else {throw PrestartFailure.unsafe}
            do {var seen=Set<String>();try walk(fd,path,"",roots[path]!,&seen);guard seen==Set(roots[path]!.keys) else {throw PrestartFailure.inventory}
                var held=stat(),current=stat();guard fstat(fd,&held)==0,lstat(path,&current)==0,stable(held,current) else {throw PrestartFailure.changed}
            } catch {close(fd);throw error};close(fd)
        }
        return paths
    }
    static func main(desktop:Bool) -> Never {
        let started=now();deadline=started+35;total=0
        do {
            if let parent=ProcessInfo.processInfo.environment["AIEB_PARENT_DEADLINE"] {
                guard let v=Double(parent),v.isFinite else {throw PrestartFailure.timeout};deadline=min(deadline,v)
            }
            try poll();var args=Array(CommandLine.arguments.dropFirst())
            descriptorPath=URL(fileURLWithPath:CommandLine.arguments[0]).standardizedFileURL.deletingLastPathComponent().appendingPathComponent("runtime.prestart").path
            var selected=desktop ? UserDefaults(suiteName:"org.aiengineeringos.desktop.candidate")?.string(forKey:"reviewedDescriptorPath") : descriptorPath
            if args.count>=2,args[0]=="--descriptor" {selected=args[1];args.removeFirst(2)}
            guard let selected=selected else {throw PrestartFailure.selection}
            descriptorPath=selected
            let raw=try descriptor(selected);let roots=try verify(raw);try poll()
            if args==["--prestart-inspect"] {
                let result:[String:Any]=["result":"VERIFIED_PRESTART","descriptor":descriptorPath,"descriptor_sha256":descriptorSHA,"roots":roots,"elapsed":now()-started,"admission":false]
                let bytes=try JSONSerialization.data(withJSONObject:result,options:[.sortedKeys]);FileHandle.standardOutput.write(bytes+Data([10]));exit(0)
            }
            // A narrow inherited pipe ties post-start checks to these exact descriptor bytes.
            var pipefd=[Int32](repeating:-1,count:2)
            guard pipe(&pipefd)==0 else {throw PrestartFailure.unsafe}
            defer {if pipefd[0]>=0 {close(pipefd[0])};if pipefd[1]>=0 {close(pipefd[1])}}
            // The proof is deliberately small, so this synchronous write cannot fill the pipe.
            let proof=Data((descriptorSHA+"\n"+String(started)+"\n"+String(deadline)+"\n").utf8)
            guard write(pipefd[1],Array(proof),proof.count)==proof.count else {throw PrestartFailure.unsafe}
            close(pipefd[1]);pipefd[1] = -1;setenv("AIEB_PRESTART_FD",String(pipefd[0]),1);setenv("AIEB_PRESTART_DESCRIPTOR",descriptorPath,1)
            setenv("AIEB_PARENT_DEADLINE",String(deadline),1);unsetenv("PYTHONPYCACHEPREFIX")
            if args.starts(with:["-I","-B","-S"]) {
                guard args.count>=4,args[3]==entryPath else {throw PrestartFailure.binding}
                args.removeFirst(4)
            }
            let strings=[interpreterPath,"-I","-B","-S",entryPath]+(desktop ? ["--desktop-local"]:[])+args
            let argv=strings.map{strdup($0)}+[nil];defer{for p in argv {free(p)}}
            try poll()
            let launch:[String:Any]=["prestart":"EXEC_ATTEMPT","elapsed":now()-started,"remaining":deadline-now()]
            FileHandle.standardError.write(try JSONSerialization.data(withJSONObject:launch,options:[.sortedKeys])+Data([10]))
            try poll();execv(interpreterPath,argv);throw PrestartFailure.unsafe
        } catch {
            let code=(error as? PrestartFailure)?.rawValue ?? PrestartFailure.unsafe.rawValue
            FileHandle.standardError.write(Data(("{\"result\":\"REJECTED\",\"classification\":\"DEPENDENCY\",\"reason\":\""+code+"\",\"effects\":\"NONE\"}\n").utf8));exit(2)
        }
    }
}
