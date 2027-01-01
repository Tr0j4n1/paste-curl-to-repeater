# Paste cURL to Repeater

**Credits:** The idea and the original extension are by [August Detlefsen (augustd)](https://github.com/augustd). This is 
a modified version of [burp-suite-paste-curl](https://github.com/augustd/burp-suite-paste-curl), which is also available 
in the BApp Store as [Paste cURL to Repeater](https://portswigger.net/bappstore/d5648b2788324b40a586a96ba8fca2bf).

### What it does
Burp Suite extension to allow pasting cURL commands into a new tab in Repeater. The pasted cURL command will be parsed 
into a raw HTTP request suitable for use with Repeater. A URL on its own can be pasted, too.

### Download
Get [paste-curl.jar](https://github.com/Tr0j4n1/paste-curl-to-repeater/releases/latest/download/paste-curl.jar) from the [latest release](https://github.com/Tr0j4n1/paste-curl-to-repeater/releases/latest) and load 
it in Burp under Extensions > Installed > Add. If an older version is loaded, remove it first.

### Usage
1. Copy a curl request (from browser developer tools, API docs, etc) or a URL
2. Right click in a pane where requests are shown (e.g. Proxy, Repeater, etc)
3. Select Extensions -> Paste cURL -> Paste cURL command or URL

A new tab will open in repeater with the parsed raw HTTP request.

If something is missing from the request, e.g. the content of an uploaded file, a message says what to add. The extension 
never reads local files and never sends the request itself.

### Supported commands
- Copied from Chrome, Firefox and Safari ("Copy as cURL", both bash and cmd), Burp, Postman, Swagger UI or mitmproxy
- Written for bash, cmd.exe or PowerShell
- Inside other text, such as a terminal prompt, a script, a code block or JSON. If there are several commands, only the 
  first one is opened

### URLs
A URL without a curl command opens as a `GET` request with the headers that Burp itself uses for a URL, which are those of 
a browser:
- The URL must be the only text in the clipboard. Blanks, line ends, quotes or `<>` around it are removed
- The path and query stay as typed, e.g. `../`, `%2e` or `<script>`. Only spaces and non-ASCII characters are encoded, and 
  `#...` is left out, as in a browser
- Without `http://` or `https://`, a domain name gets `https`. IP addresses, `localhost` and names with a port get `http`, 
  except for ports that end in `443`
- A URL that was split into several lines is joined, and only the first of several URLs is opened, both with a message

### Differences from curl
The request has the bytes that curl would send over HTTP/1.1, including the `User-Agent` and `Accept` headers that curl 
adds, except that:
- `../`, `{a,b}` and `[1-3]` stay in the URL as typed. curl would shorten or expand them
- Spaces in the URL are sent as `%20`. curl refuses such a URL
- A body that is already in chunks is not split into chunks again
- Firefox and Safari copy `é` in a body as `\xe9`, which curl sends as a single byte. It is changed back to UTF-8, with 
  a message, if the `Content-Type` is a text format
- Variables and `$(...)` stay as they are, because only the shell knows their values
- Logins that need an answer from the server (`--digest`, `--ntlm`) are left out, with a message

### Changes
Compared with version 1.1 in the BApp Store:
- `CommandLine.java` (new) reads a command by the rules of the shell it was written for: bash, cmd.exe or PowerShell
- `CurlParser.java` (mostly rewritten) builds the complete request and supports more options of curl
- `MultipartForm.java` (new) builds file upload forms given with `-F`
- `PlainUrl.java` (new) opens a URL that was copied without a curl command
- `MenuItemsProvider.java` (changed) hands the finished request to Burp, so that Burp does not add or merge headers. It 
  says what is missing from a request, and no longer writes the clipboard to the log
- `CurlParserTest.java` has more tests, `PlainUrlTest.java` is new, and `pom.xml` packs the license into the jar instead 
  of Burp's API

### Build
`mvn package` runs the tests and creates `target/burp-suite-paste-curl-1.0-SNAPSHOT.jar`. GitHub does the same for 
[every push](https://github.com/Tr0j4n1/paste-curl-to-repeater/actions/workflows/build.yml). The jar of each run stays under Artifacts for 90 days, for users who are 
signed in to GitHub.

To make a release, [draft one on GitHub](https://github.com/Tr0j4n1/paste-curl-to-repeater/releases/new) with a new tag such as `v1.0.1` and publish it, or push a 
new tag with git. GitHub adds the jar after about a minute.

### License
[Apache License 2.0](LICENSE), like the original.
