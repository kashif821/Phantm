# Supported risky-call rules

Phantm ships with language-aware risky-call rules documented below. Rules are
matched against AST-resolved call names (imports, aliases, namespaces, and
declared receiver types where available), not against comments or string literals.

Use `.phantm.toml` to add custom rules or disable built-in calls. See the
Configuration section in the README for the schema.

## Rule categories

| Category | Purpose |
| --- | --- |
| `SQL injection` | Query execution/raw SQL sinks (regex patterns). |
| `SSRF` | Outbound HTTP, socket, and URL fetch sinks. |
| `XSS` | DOM/HTML injection sinks (JavaScript/TypeScript). |
| `command execution` | Shell, process, eval, or dynamic-code execution sinks. |
| `deserialization` | Native or unsafe object/parser deserialization sinks. |
| `path traversal` | Filesystem mutation and file read/write/open sinks. |
| `template injection` | Dynamic template or expression evaluation sinks. |
| `weak crypto` | MD5, SHA-1, DES/3DES, RC4/RC2, and ECB usage. |

## Languages

### go

Go uses the `go/parser` + `go/ast` extractor with these import-path-qualified calls:

- `os/exec.Command`
- `os/exec.CommandContext`
- `syscall.Exec`
- `os.StartProcess`
- `os.RemoveAll`
- `net/http.Get`
- `net/http.Post`
- `net/http.PostForm`
- `net/http.Head`
- `net/http.NewRequest`
- `net/http.NewRequestWithContext`
- `net.Dial`
- `net.DialTimeout`
- `plugin.Open`
- `text/template.HTML`
- `text/template.HTMLAttr`
- `text/template.JS`
- `text/template.JSStr`
- `text/template.URL`
- `crypto/md5.New`
- `crypto/sha1.New`

Custom Go rules may also use the selector form such as `exec.Command`.

### javascript

**SQL injection**

- pattern: `(?:^|\.)(?:query|raw|execute|exec|prepare)$`

**SSRF**

- WebSocket
- axios
- axios.delete
- axios.get
- axios.patch
- axios.post
- axios.put
- axios.request
- bent
- fetch
- got
- http.get
- http.request
- https.get
- https.request
- needle.get
- node-fetch
- phin
- request
- superagent.get
- undici.request
- websocket.connect

**XSS**

- pattern: `(?:^|\.)(?:innerHTML|outerHTML|insertAdjacentHTML)$`
- dangerouslySetInnerHTML
- document.write
- document.writeln
- innerHTML
- insertAdjacentHTML
- outerHTML

**command execution**

- Function
- child_process
- child_process.Exec
- child_process.exec
- child_process.execFile
- child_process.execFileSync
- child_process.execSync
- child_process.fork
- child_process.spawn
- child_process.spawnSync
- eval
- global.eval
- globalThis.eval
- module._compile
- process.binding
- process.dlopen
- vm.Script
- vm.compileFunction
- vm.runInContext
- vm.runInNewContext
- vm.runInThisContext
- window.eval
- worker_threads.Worker

**deserialization**

- JSON.parse
- funcster.funcster
- js-yaml.load
- js-yaml.safeLoad
- node-serialize.unserialize
- serialize-javascript.deserialize
- serialize-to-js.deserialize
- v8.deserialize
- vm.runInContext
- vm.runInNewContext
- yaml.load

**path traversal**

- fs.appendFile
- fs.appendFileSync
- fs.chmod
- fs.chmodSync
- fs.chown
- fs.chownSync
- fs.copyFile
- fs.copyFileSync
- fs.cp
- fs.cpSync
- fs.createReadStream
- fs.createWriteStream
- fs.link
- fs.linkSync
- fs.mkdir
- fs.mkdirSync
- fs.open
- fs.openSync
- fs.promises.appendFile
- fs.promises.chmod
- fs.promises.chown
- fs.promises.copyFile
- fs.promises.cp
- fs.promises.mkdir
- fs.promises.open
- fs.promises.readFile
- fs.promises.readdir
- fs.promises.rename
- fs.promises.rm
- fs.promises.rmdir
- fs.promises.unlink
- fs.promises.writeFile
- fs.readFile
- fs.readFileSync
- fs.rename
- fs.renameSync
- fs.rm
- fs.rmSync
- fs.rmdir
- fs.rmdirSync
- fs.symlink
- fs.symlinkSync
- fs.truncate
- fs.truncateSync
- fs.unlink
- fs.unlinkSync
- fs.writeFile
- fs.writeFileSync
- path.join
- path.normalize
- path.parse
- path.relative
- path.resolve

**weak crypto**

- crypto.createCipher
- crypto.createCipher (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createCipheriv
- crypto.createCipheriv (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createDecipher
- crypto.createDecipher (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createDecipheriv
- crypto.createDecipheriv (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createHash
- crypto.createHash (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createHmac
- crypto.createHmac (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createSign
- crypto.createSign (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createVerify
- crypto.createVerify (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)

### typescript

**SQL injection**

- pattern: `(?:^|\.)(?:query|raw|execute|exec|prepare)$`

**SSRF**

- WebSocket
- axios
- axios.delete
- axios.get
- axios.patch
- axios.post
- axios.put
- axios.request
- bent
- fetch
- got
- http.get
- http.request
- https.get
- https.request
- needle.get
- node-fetch
- phin
- request
- superagent.get
- undici.request
- websocket.connect

**XSS**

- pattern: `(?:^|\.)(?:innerHTML|outerHTML|insertAdjacentHTML)$`
- dangerouslySetInnerHTML
- document.write
- document.writeln
- innerHTML
- insertAdjacentHTML
- outerHTML

**command execution**

- Function
- child_process
- child_process.Exec
- child_process.exec
- child_process.execFile
- child_process.execFileSync
- child_process.execSync
- child_process.fork
- child_process.spawn
- child_process.spawnSync
- eval
- global.eval
- globalThis.eval
- module._compile
- process.binding
- process.dlopen
- vm.Script
- vm.compileFunction
- vm.runInContext
- vm.runInNewContext
- vm.runInThisContext
- window.eval
- worker_threads.Worker

**deserialization**

- JSON.parse
- funcster.funcster
- js-yaml.load
- js-yaml.safeLoad
- node-serialize.unserialize
- serialize-javascript.deserialize
- serialize-to-js.deserialize
- v8.deserialize
- vm.runInContext
- vm.runInNewContext
- yaml.load

**path traversal**

- fs.appendFile
- fs.appendFileSync
- fs.chmod
- fs.chmodSync
- fs.chown
- fs.chownSync
- fs.copyFile
- fs.copyFileSync
- fs.cp
- fs.cpSync
- fs.createReadStream
- fs.createWriteStream
- fs.link
- fs.linkSync
- fs.mkdir
- fs.mkdirSync
- fs.open
- fs.openSync
- fs.promises.appendFile
- fs.promises.chmod
- fs.promises.chown
- fs.promises.copyFile
- fs.promises.cp
- fs.promises.mkdir
- fs.promises.open
- fs.promises.readFile
- fs.promises.readdir
- fs.promises.rename
- fs.promises.rm
- fs.promises.rmdir
- fs.promises.unlink
- fs.promises.writeFile
- fs.readFile
- fs.readFileSync
- fs.rename
- fs.renameSync
- fs.rm
- fs.rmSync
- fs.rmdir
- fs.rmdirSync
- fs.symlink
- fs.symlinkSync
- fs.truncate
- fs.truncateSync
- fs.unlink
- fs.unlinkSync
- fs.writeFile
- fs.writeFileSync
- path.join
- path.normalize
- path.parse
- path.relative
- path.resolve

**weak crypto**

- crypto.createCipher
- crypto.createCipher (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createCipheriv
- crypto.createCipheriv (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createDecipher
- crypto.createDecipher (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createDecipheriv
- crypto.createDecipheriv (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createHash
- crypto.createHash (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createHmac
- crypto.createHmac (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createSign
- crypto.createSign (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- crypto.createVerify
- crypto.createVerify (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)

### python

**SQL injection**

- pattern: `(?:^|\.)(?:execute|executemany|executescript|raw)$`

**SSRF**

- aiohttp.ClientSession
- aiohttp.request
- http.client.HTTPConnection
- http.client.HTTPSConnection
- httpx.AsyncClient
- httpx.Client
- httpx.delete
- httpx.get
- httpx.head
- httpx.options
- httpx.patch
- httpx.post
- httpx.put
- httpx.request
- pycurl.Curl
- requests.Session
- requests.delete
- requests.get
- requests.head
- requests.options
- requests.patch
- requests.post
- requests.put
- requests.request
- socket.create_connection
- urllib.request.Request
- urllib.request.urlopen
- urllib.urlopen
- urllib3.PoolManager.request
- urllib3.request

**command execution**

- asyncio.create_subprocess_exec
- asyncio.create_subprocess_shell
- builtins.compile
- builtins.eval
- builtins.exec
- commands.getoutput
- commands.getstatusoutput
- compile
- eval
- exec
- os.execl
- os.execle
- os.execlp
- os.execlpe
- os.execv
- os.execve
- os.execvp
- os.execvpe
- os.fork
- os.popen
- os.spawnl
- os.spawnle
- os.spawnlp
- os.spawnlpe
- os.spawnv
- os.spawnve
- os.spawnvp
- os.spawnvpe
- os.startfile
- os.system
- os.system
- pty.spawn
- subprocess.Popen
- subprocess.call
- subprocess.check_call
- subprocess.check_output
- subprocess.getoutput
- subprocess.getstatusoutput
- subprocess.run

**deserialization**

- builtins.__import__
- cPickle.load
- cPickle.loads
- cloudpickle.load
- cloudpickle.loads
- dill.load
- dill.loads
- joblib.load
- jsonpickle.decode
- jsonpickle.unpickler.decode
- marshal.load
- marshal.loads
- numpy.load
- numpy.loads
- pandas.read_pickle
- pickle.load
- pickle.loads
- shelve.open
- torch.load
- yaml.full_load
- yaml.load
- yaml.unsafe_load

**path traversal**

- builtins.open
- io.open
- open
- os.chmod
- os.chown
- os.link
- os.open
- os.remove
- os.removedirs
- os.rename
- os.replace
- os.rmdir
- os.symlink
- os.unlink
- pathlib.Path.open
- pathlib.Path.read_bytes
- pathlib.Path.read_text
- pathlib.Path.rmdir
- pathlib.Path.unlink
- pathlib.Path.write_bytes
- pathlib.Path.write_text
- shutil.copy
- shutil.copy2
- shutil.copyfile
- shutil.copytree
- shutil.move
- shutil.rmtree
- shutil.unpack_archive

**template injection**

- builtins.eval
- django.utils.safestring.mark_safe
- flask.render_template_string
- jinja2.Environment.from_string
- jinja2.Template
- mako.template.Template
- markupsafe.Markup

**weak crypto**

- Crypto.Hash.MD5.new
- Crypto.Hash.SHA1.new
- cryptography.hazmat.primitives.ciphers.algorithms.ARC4 (args: `(?i)(?:md5|sha-?1|des|rc4|ecb)`)
- cryptography.hazmat.primitives.hashes.Hash (args: `(?i)(?:md5|sha-?1|des|rc4|ecb)`)
- cryptography.hazmat.primitives.hashes.MD5
- cryptography.hazmat.primitives.hashes.SHA1
- hashlib.md5
- hashlib.new (args: `(?i)(?:md5|sha-?1|des|rc4|ecb)`)
- hashlib.sha1

### java

**SQL injection**

- pattern: `(?:^|\.)(?:execute|executeQuery|executeUpdate|executeLargeUpdate|prepareStatement|createNativeQuery|createQuery|findBySql)$`

**SSRF**

- HttpClient.send
- HttpURLConnection.connect
- RestTemplate.exchange
- RestTemplate.getForObject
- URL.openConnection
- URL.openStream
- java.net.HttpURLConnection.connect
- java.net.HttpURLConnection.getInputStream
- java.net.HttpURLConnection.getOutputStream
- java.net.HttpURLConnection.getResponseCode
- java.net.URL.<init>
- java.net.URL.getContent
- java.net.URL.openConnection
- java.net.URL.openStream
- java.net.http.HttpClient.send
- java.net.http.HttpClient.sendAsync
- java.net.http.HttpRequest.newBuilder
- okhttp3.OkHttpClient.newCall
- okhttp3.Request.Builder
- org.springframework.web.client.RestTemplate.exchange
- org.springframework.web.client.RestTemplate.getForEntity
- org.springframework.web.client.RestTemplate.getForObject
- org.springframework.web.client.RestTemplate.postForEntity
- org.springframework.web.client.RestTemplate.postForObject
- org.springframework.web.reactive.function.client.WebClient.get

**command execution**

- Class.forName
- ProcessBuilder.start
- Runtime.exec
- Runtime.getRuntime.exec
- System.load
- System.loadLibrary
- java.lang.Class.forName
- java.lang.ProcessBuilder.start
- java.lang.ProcessBuilder.startPipeline
- java.lang.Runtime.exec
- java.lang.Runtime.getRuntime.exec
- java.lang.Runtime.load
- java.lang.Runtime.loadLibrary
- java.lang.System.load
- java.lang.System.loadLibrary
- java.lang.System.setSecurityManager
- javax.script.ScriptEngine.eval
- javax.script.ScriptEngineManager

**deserialization**

- ObjectInputStream.<init>
- ObjectInputStream.readObject
- ObjectInputStream.readUnshared
- ObjectMapper.readValue
- XMLDecoder.readObject
- XStream.fromXML
- Yaml.load
- com.fasterxml.jackson.databind.ObjectMapper.enableDefaultTyping
- com.fasterxml.jackson.databind.ObjectMapper.readValue
- com.thoughtworks.xstream.XStream.fromXML
- java.beans.XMLDecoder.<init>
- java.beans.XMLDecoder.readObject
- java.io.ObjectInputStream
- java.io.ObjectInputStream.<init>
- java.io.ObjectInputStream.readObject
- java.io.ObjectInputStream.readUnshared
- org.yaml.snakeyaml.Yaml.load

**path traversal**

- File.delete
- File.deleteOnExit
- Files.copy
- Files.delete
- Files.deleteIfExists
- Files.move
- Files.newInputStream
- Files.newOutputStream
- Files.write
- java.io.File.delete
- java.io.File.deleteOnExit
- java.io.FileInputStream.<init>
- java.io.FileOutputStream.<init>
- java.io.FileReader.<init>
- java.io.FileWriter.<init>
- java.io.RandomAccessFile.<init>
- java.nio.file.Files.copy
- java.nio.file.Files.delete
- java.nio.file.Files.deleteIfExists
- java.nio.file.Files.move
- java.nio.file.Files.newBufferedReader
- java.nio.file.Files.newBufferedWriter
- java.nio.file.Files.newInputStream
- java.nio.file.Files.newOutputStream
- java.nio.file.Files.write

**template injection**

- freemarker.template.Template.process
- javax.el.ExpressionFactory.createValueExpression
- javax.script.ScriptEngine.eval
- org.springframework.expression.spel.standard.SpelExpressionParser.parseExpression
- org.thymeleaf.TemplateEngine.process

**weak crypto**

- java.security.KeyFactory.getInstance
- java.security.KeyFactory.getInstance (args: `(?i)(?:md5|sha-?1|des|3des|rc4|rc2|ecb)`)
- java.security.MessageDigest.getInstance
- java.security.MessageDigest.getInstance (args: `(?i)(?:md5|sha-?1|des|3des|rc4|rc2|ecb)`)
- java.security.SecureRandom
- javax.crypto.Cipher.getInstance
- javax.crypto.Cipher.getInstance (args: `(?i)(?:md5|sha-?1|des|3des|rc4|rc2|ecb)`)

### ruby

**SQL injection**

- pattern: `(?:^|\.)(?:execute|exec_query|find_by_sql|select_all|select_values|execute_sql)$`

**SSRF**

- Excon.get
- Excon.post
- Faraday.get
- Faraday.post
- HTTParty.delete
- HTTParty.get
- HTTParty.post
- HTTParty.put
- Net.HTTP.get
- Net.HTTP.new
- Net.HTTP.post
- Net.HTTP.request
- Net.HTTP.start
- RestClient.delete
- RestClient.get
- RestClient.post
- RestClient.put
- Typhoeus.get
- Typhoeus.post
- URI.open
- open-uri.open

**command execution**

- IO.popen
- Kernel.eval
- Kernel.exec
- Kernel.open
- Kernel.spawn
- Kernel.system
- Open3.capture2
- Open3.capture2e
- Open3.capture3
- Open3.pipeline
- Open3.popen2
- Open3.popen2e
- Open3.popen3
- Process.exec
- Process.fork
- Process.spawn
- URI.open
- `
- binding.eval
- class_eval
- eval
- exec
- instance_eval
- module_eval
- open-uri.open
- spawn
- system

**deserialization**

- CSV.load
- ERB.new
- JSON.parse
- Marshal.load
- Marshal.restore
- Oj.load
- Oj.object_load
- Ox.load
- Psych.load
- Psych.unsafe_load
- YAML.load
- YAML.unsafe_load

**path traversal**

- Dir.delete
- Dir.mkdir
- Dir.rmdir
- File.delete
- File.open
- File.rename
- File.unlink
- File.write
- FileUtils.cp
- FileUtils.cp_r
- FileUtils.mkdir_p
- FileUtils.mv
- FileUtils.rm
- FileUtils.rm_r
- FileUtils.rm_rf
- Pathname.open
- Pathname.read
- Pathname.rmtree
- Pathname.unlink
- Pathname.write

**weak crypto**

- Digest.MD5.digest
- Digest.MD5.hexdigest
- Digest.MD5.hexdigest!
- Digest.MD5.new
- Digest.SHA1.digest
- Digest.SHA1.hexdigest
- Digest.SHA1.hexdigest!
- Digest.SHA1.new
- Digest::MD5.digest
- Digest::MD5.hexdigest
- Digest::MD5.new
- Digest::SHA1.digest
- Digest::SHA1.hexdigest
- Digest::SHA1.new
- OpenSSL.Digest.new
- OpenSSL.Digest.new (args: `(?i)(?:md5|sha-?1|des|rc4|ecb)`)

### php

**SQL injection**

- ->exec
- ->execute
- ->multi_query
- ->prepare
- ->query
- ->raw
- DB::delete
- DB::insert
- DB::raw
- DB::select
- DB::selectOne
- DB::statement
- DB::update
- PDO::exec
- PDO::prepare
- PDO::query
- mysql_query
- mysqli_multi_query
- mysqli_query
- mysqli_real_query
- pg_query
- pg_query_params
- pg_send_query
- sqlite_exec
- sqlite_query

**SSRF**

- Requests.request
- SoapClient
- copy
- curl_exec
- curl_multi_exec
- file
- file_get_contents
- fopen
- fsockopen
- get_headers
- guzzlehttp.get
- guzzlehttp.request
- mail
- pfsockopen
- readfile
- stream_socket_client

**command execution**

- `
- assert
- create_function
- eval
- exec
- passthru
- pcntl_exec
- pcntl_fork
- popen
- preg_replace
- proc_open
- shell_exec
- system

**deserialization**

- Yaml.parse
- Yaml.parseFile
- igbinary_unserialize
- simplexml_load_file
- simplexml_load_string
- unserialize
- unserialize_callback_func
- yaml_parse
- yaml_parse_file

**path traversal**

- ->delete
- ->exec
- ->execute
- ->put
- ->query
- ->unlink
- ->write
- chmod
- chown
- copy
- file
- file_put_contents
- fopen
- glob
- include
- include_once
- mkdir
- move_uploaded_file
- opendir
- readfile
- rename
- require
- require_once
- rmdir
- scandir
- unlink

**template injection**

- Smarty.display
- Smarty.fetch
- Twig.Environment.createTemplate
- assert
- create_function
- eval
- twig.Twig_Environment.createTemplate

**weak crypto**

- crypt
- hash (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- hash_file (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- hash_hmac (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- hash_pbkdf2
- md5
- md5_file
- openssl_decrypt (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- openssl_encrypt (args: `(?i)(?:md5|sha-?1|des|rc4|rc2|ecb)`)
- password_hash
- sha1
- sha1_file

### csharp

**SQL injection**

- pattern: `(?:^|\.)(?:ExecuteReader|ExecuteNonQuery|ExecuteScalar|ExecuteXmlReader|Execute|Query)$`

**SSRF**

- HttpClient.GetAsync
- HttpClient.GetStringAsync
- HttpClient.PostAsync
- HttpClient.SendAsync
- HttpWebRequest.GetResponse
- RestClient.Execute
- RestSharp.RestClient.Execute
- RestSharp.RestClient.ExecuteAsync
- System.Net.Http.HttpClient.DeleteAsync
- System.Net.Http.HttpClient.GetAsync
- System.Net.Http.HttpClient.GetByteArrayAsync
- System.Net.Http.HttpClient.GetStreamAsync
- System.Net.Http.HttpClient.GetStringAsync
- System.Net.Http.HttpClient.PatchAsync
- System.Net.Http.HttpClient.PostAsync
- System.Net.Http.HttpClient.PutAsync
- System.Net.Http.HttpClient.Send
- System.Net.Http.HttpClient.SendAsync
- System.Net.HttpWebRequest.GetResponse
- System.Net.HttpWebRequest.GetResponseAsync
- System.Net.WebClient.DownloadData
- System.Net.WebClient.DownloadDataAsync
- System.Net.WebClient.DownloadFile
- System.Net.WebClient.DownloadFileAsync
- System.Net.WebClient.DownloadString
- System.Net.WebClient.DownloadStringAsync
- System.Net.WebClient.UploadData
- System.Net.WebClient.UploadString
- System.Net.WebClient.UploadValues
- System.Net.WebRequest.Create
- WebClient.DownloadFile
- WebClient.DownloadString
- WebRequest.Create

**command execution**

- Activator.CreateInstance
- Assembly.Load
- Assembly.LoadFile
- Assembly.LoadFrom
- CSharpScript.EvaluateAsync
- Microsoft.CSharp.CSharpCodeProvider
- Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript.EvaluateAsync
- Process.Start
- System.Activator.CreateInstance
- System.CodeDom.Compiler.CompilerParameters
- System.Diagnostics.Process.Start
- System.Diagnostics.Process.StartInfo
- System.Diagnostics.ProcessStartInfo.FileName
- System.Reflection.Assembly.Load
- System.Reflection.Assembly.LoadFile
- System.Reflection.Assembly.LoadFrom
- System.Reflection.Assembly.LoadWithPartialName
- System.Type.GetType
- Type.GetType

**deserialization**

- BinaryFormatter.<init>
- BinaryFormatter.Deserialize
- BinaryFormatter.UnsafeDeserialize
- DataContractSerializer.ReadObject
- DataSet.ReadXml
- JavaScriptSerializer.Deserialize
- LosFormatter.Deserialize
- NetDataContractSerializer.Deserialize
- ObjectStateFormatter.Deserialize
- SoapFormatter.Deserialize
- System.Data.DataSet.ReadXml
- System.Data.DataSet.ReadXmlSchema
- System.Runtime.Serialization.DataContractSerializer.ReadObject
- System.Runtime.Serialization.Formatters.Binary.BinaryFormatter.<init>
- System.Runtime.Serialization.Formatters.Binary.BinaryFormatter.Deserialize
- System.Runtime.Serialization.Formatters.Binary.BinaryFormatter.UnsafeDeserialize
- System.Runtime.Serialization.Formatters.Soap.SoapFormatter.Deserialize
- System.Runtime.Serialization.NetDataContractSerializer.Deserialize
- System.Web.Script.Serialization.JavaScriptSerializer.Deserialize
- System.Web.UI.LosFormatter.Deserialize
- System.Web.UI.ObjectStateFormatter.Deserialize
- System.Xaml.XamlReader.Load
- System.Xml.Serialization.XmlSerializer.Deserialize
- XamlReader.Load
- XmlSerializer.Deserialize

**path traversal**

- Directory.CreateDirectory
- Directory.Delete
- File.Copy
- File.Delete
- File.Move
- File.Open
- File.ReadAllBytes
- File.ReadAllText
- File.WriteAllBytes
- File.WriteAllText
- FileInfo.Delete
- System.IO.Directory.CreateDirectory
- System.IO.Directory.Delete
- System.IO.Directory.EnumerateFiles
- System.IO.Directory.GetFiles
- System.IO.Directory.Move
- System.IO.File.AppendAllText
- System.IO.File.Copy
- System.IO.File.Delete
- System.IO.File.Move
- System.IO.File.Open
- System.IO.File.OpenRead
- System.IO.File.OpenWrite
- System.IO.File.ReadAllBytes
- System.IO.File.ReadAllLines
- System.IO.File.ReadAllText
- System.IO.File.WriteAllBytes
- System.IO.File.WriteAllLines
- System.IO.File.WriteAllText
- System.IO.FileInfo.CopyTo
- System.IO.FileInfo.Delete
- System.IO.FileInfo.MoveTo
- System.IO.FileInfo.Open
- System.IO.FileInfo.OpenRead
- System.IO.FileInfo.OpenWrite
- System.IO.FileStream.<init>
- System.IO.StreamReader.<init>
- System.IO.StreamWriter.<init>

**template injection**

- ObjectStateFormatter.Deserialize
- System.CodeDom.Compiler.TempFileCollection
- System.Web.UI.ObjectStateFormatter.Deserialize
- System.Xaml.XamlReader.Load
- XamlReader.Load

**weak crypto**

- DES.Create
- MD5.Create
- MD5CryptoServiceProvider
- RC2.Create
- SHA1.Create
- SHA1CryptoServiceProvider
- SHA1Managed
- System.Security.Cryptography.DES.Create
- System.Security.Cryptography.MD5.Create
- System.Security.Cryptography.MD5.HashData
- System.Security.Cryptography.MD5CryptoServiceProvider
- System.Security.Cryptography.RC2.Create
- System.Security.Cryptography.SHA1.Create
- System.Security.Cryptography.SHA1.HashData
- System.Security.Cryptography.SHA1CryptoServiceProvider
- System.Security.Cryptography.SHA1Managed
- System.Security.Cryptography.TripleDES.Create
- TripleDES.Create

## Matching behavior and limits

- JavaScript/TypeScript also inspect `innerHTML`/`outerHTML` assignments, `dangerouslySetInnerHTML`, `insertAdjacentHTML`, template-literal expressions, and static `require()`/ES imports (including `tsconfig.json` path aliases).
- Python resolves `import`, multi-line `from ... import (...)`, aliases, and preserves relative import prefixes. Imports alone are never reported.
- Java and C# resolve imports, `using` aliases/static usings, and declared variable/parameter types. Regexp SQL rules only fire when the receiver type is known or resolvable; bare calls such as `exec(...)` or `Delete(...)` are not matched.
- Ruby matches parentheses-less calls, symbols, `%x`/backtick subshells, and interpolation without matching comments or plain strings.
- PHP resolves `use`/`use function` aliases and namespace context; fully qualified `\system()` matches while namespaced unrelated calls do not.
- Rules inspect AST nodes only, so comments and plain string literals are ignored. `.phantm.toml` custom rules can add exact calls, `*` wildcards, regexp `pattern`s, or optional `args_pattern`s.
