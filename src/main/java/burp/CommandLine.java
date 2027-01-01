package burp;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A curl command found in a text, split into arguments the way the shell it was written for does it: bash (and other
 * POSIX shells), Windows cmd.exe or PowerShell.
 * <p>
 * All text is handled as bytes, one per char (see {@link #toBytes}), so that escapes such as \xff keep their value.
 */
final class CommandLine {

    private enum Shell { POSIX, CMD, POWERSHELL }

    /** The word curl, alone or at the end of a path such as /usr/bin/curl or "C:\Program Files\curl\curl.exe". */
    private static final Pattern CURL = Pattern.compile(
            "(?i)(?<![\\w.-]|[\\w.-]@)curl(\\.exe)?(?=\\^?[\"']?(?:\\s|\u00c2\u00a0|\u00e2\u0080[\u0080-\u008b]|$|[\\\\^`][ \\t]*\\r?\\n))");
    /** A line that starts with an option belongs to the command above it, even if the line continuation got lost. */
    private static final Pattern OPTION_LINE = Pattern.compile("\\n[ \\t]*--?[A-Za-z0-9]");
    /** What a terminal prints in front of a continued line. */
    private static final Pattern PROMPT = Pattern.compile("> +");
    private static final Pattern CMD_PROMPT = Pattern.compile("More\\? +");
    private static final Pattern POWERSHELL_PROMPT = Pattern.compile(">> +");
    /** A value to fill in, such as &lt;token>, and not a redirection. */
    private static final Pattern PLACEHOLDER = Pattern.compile("<[A-Za-z][\\w.-]*(?: [\\w.-]+){0,5}>");
    private static final Pattern REDIRECT = Pattern.compile("\\d*(<<<|<<-?|<>|<&|>>|>&|>\\||[<>])|&>>?");
    private static final Pattern CMD_REDIRECT = Pattern.compile("[<>]{1,2}&?[ \\t]*(?:\"[^\"\\n]*\"?|[^\\s&|]*)");
    private static final Pattern HERE_STRING = Pattern.compile("@[\"'][ \\t]*\\r?\\n");
    private static final Pattern PRINTF_ESCAPE = Pattern.compile("\\\\x([01][0-9a-f])");
    private static final Pattern AFTER_SEPARATOR = Pattern.compile("[^\\s&;|\"'<>]+");
    private static final Pattern LINE_START = Pattern.compile("(?s)(?:.*[$#>%] ?|\\s*)(?:sudo )?[\"'^]*");

    /** The arguments after the word curl. */
    final List<String> args = new ArrayList<>();
    /** What the command reads from standard input, if the text contains it (a here-document), or null. */
    String stdin;
    /** Whether the text ends inside a quoted string or after an open line continuation. */
    boolean cutOff;
    /** Whether nothing but a prompt comes before the command on its line. */
    boolean startsLine;
    /** Index of the end of the word curl in the searched text. */
    int wordEnd;

    private final String s;
    private final int start;
    private final Shell shell;
    /** The current position in s; at the end that of the text after the command. */
    private int i;
    /** The command that holds this one in quotes, or null. */
    private CommandLine outer;
    private boolean windowsProgram;
    private boolean inBackticks;
    private boolean singleQuotes;
    /** Whether there is a $( without an end, so that it is not worth looking for the end of others. */
    private boolean openSubstitution;
    /** Set when the text turns out to be written for another shell. */
    private Shell otherShell;
    /** Set when the quotes or dashes were changed by a word processor. */
    private boolean typographic;
    /** Whether that was undone already. */
    private boolean straightened;
    /** Whether \xe9 in $'...' is the character \u00e9, and not the byte. */
    private boolean hexIsCharacter;

    private CommandLine(String text, int start, Shell shell) {
        // the line ends of Windows matter to bash, which would send those inside quotes, but not to cmd.exe
        this.s = shell == Shell.CMD ? text.substring(start).replace("\r\n", "\n") : text;
        this.start = shell == Shell.CMD ? 0 : start;
        this.i = this.start;
        this.shell = shell;
    }

    /** A command that does not come from a text. Its arguments are bytes, too. */
    CommandLine(List<String> args) {
        this("", 0, Shell.POSIX);
        this.args.addAll(args);
    }

    /** Encodes text as UTF-8, with one char per byte. */
    static String toBytes(String text) {
        return new String(text.getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
    }

    /** Returns the text after this command. */
    String rest() {
        return outer != null ? outer.rest() : s.substring(Math.min(i, s.length()));
    }

    boolean isFollowedBy(char c) {
        return outer != null ? outer.isFollowedBy(c) : i < s.length() && s.charAt(i) == c;
    }

    /** Returns the first curl command in the text at or after the index, or null if there is none. */
    static CommandLine find(String text, int from) {
        Matcher curl = CURL.matcher(text);
        if (!curl.find(from)) return null;

        int end = curl.end();
        int start = curl.start(); // of the path
        while (start > 0 && "\"'`(=;|& \t\n".indexOf(text.charAt(start - 1)) == -1) start--;
        char quote = start > 0 ? text.charAt(start - 1) : '\n';
        CommandLine line = null;

        if ((quote == '"' || quote == '\'') && !text.startsWith(String.valueOf(quote), end)) {
            // sh -c "curl ...": the quoted string holds the whole command
            CommandLine quoted = new CommandLine(text, start - 1, Shell.POSIX);
            line = find(quoted.quotedCommand(), 0);
            if (line != null) {
                line.cutOff |= quoted.cutOff;
                line.outer = quoted;
            }
        }
        if (line == null) {
            int argsStart = end;
            if (text.startsWith("^\"", end)) argsStart += 2;
            else if (end < text.length() && "\"'".indexOf(text.charAt(end)) >= 0) argsStart++;
            line = read(text, argsStart, curl.group(1) != null, quote == '`');
        }
        line.wordEnd = end;
        String before = text.substring(Math.max(0, start - 200), start);
        line.startsLine = LINE_START.matcher(before.substring(before.lastIndexOf('\n') + 1)).matches();
        return line;
    }

    private static CommandLine read(String text, int start, boolean windowsProgram, boolean inBackticks) {
        Shell shell = Shell.POSIX;
        boolean straightened = false;
        while (true) {
            CommandLine line = new CommandLine(text, start, shell);
            line.straightened = straightened;
            line.windowsProgram = windowsProgram;
            line.inBackticks = inBackticks;
            if (shell == Shell.CMD) line.readCmd();
            else line.readShell();

            if (line.typographic) {
                text = text.substring(0, start) + straighten(text.substring(start));
                straightened = true;
            } else if (line.otherShell != null) {
                shell = line.otherShell;
            } else {
                return line;
            }
        }
    }

    /** Reads the command again, with \xe9 in $'...' as the character \u00e9 instead of the byte. */
    CommandLine withHexCharacters() {
        if (shell != Shell.POSIX) return this;
        CommandLine line = new CommandLine(s, start, shell);
        line.straightened = straightened;
        line.windowsProgram = windowsProgram;
        line.inBackticks = inBackticks;
        line.hexIsCharacter = true;
        line.readShell();
        return line;
    }

    // ---- bash and PowerShell

    private void readShell() {
        HereDocument hereDocument = null;
        while (true) {
            skipBlanks();
            if (otherShell != null || i >= s.length()) break;
            char c = s.charAt(i);

            if (c == '\n') {
                if (hereDocument != null || !looksLike(OPTION_LINE)) break;
                i++;
                continue;
            }
            if (c == '#') { // a comment
                while (i < s.length() && s.charAt(i) != '\n') i++;
                continue;
            }

            Matcher redirect = REDIRECT.matcher(s).region(i, s.length());
            if (redirect.lookingAt() && !looksLike(PLACEHOLDER)) {
                String operator = redirect.group(1) == null ? "" : redirect.group(1);
                i = redirect.end();
                skipBlanks();
                int start = i;
                String target = word();
                if (operator.equals("<<<")) {
                    stdin = target + "\n";
                } else if (operator.startsWith("<<")) {
                    boolean literal = s.substring(start, i).matches("(?s).*[\"'\\\\].*");
                    hereDocument = new HereDocument(target, literal, operator.endsWith("-"));
                }
                continue;
            }

            int start = i;
            String word = word();
            if (otherShell != null || typographic) return;
            if (i == start) break; // ; | & ) or the closing ` of inline code: the end of the command
            args.add(word);
            if (args.size() == 2 && isSentence()) return;
        }

        if (hereDocument != null) { // starts on the next line, whatever comes after the command, e.g. | jq
            while (i < s.length() && s.charAt(i) != '\n') i++;
            readHereDocument(hereDocument);
        }
        if (shell == Shell.POWERSHELL || windowsProgram && singleQuotes) args.replaceAll(CommandLine::unescapeQuotes);
    }

    /** Whether the first two words show that this is not a command. The rest may be a long text and is not read then. */
    private boolean isSentence() {
        return args.stream().noneMatch(word -> word.isBlank() || word.startsWith("-")) && !CurlParser.isClearlyUrl(args.get(0));
    }

    private void skipBlanks() {
        while (i < s.length() && (blank(i) > 0 || s.charAt(i) != '\n' && continuation())) i += blank(i);
    }

    /** Length of the blank at the index, or 0. Text copied from web pages may contain special spaces of 2 or 3 bytes. */
    private int blank(int index) {
        if (index >= s.length()) return 0;
        char c = s.charAt(index);
        if (c == ' ' || c == '\t' || c == '\r') return 1;
        if (s.startsWith("\u00c2\u00a0", index)) return 2; // no-break space
        // from en quad to zero width space, and byte order mark
        boolean wide = s.startsWith("\u00e2\u0080", index) && index + 2 < s.length() && s.charAt(index + 2) <= '\u008b';
        return wide || s.startsWith("\u00ef\u00bb\u00bf", index) ? 3 : 0;
    }

    /**
     * Skips an escape character at the end of a line, together with the line end and the prompt a terminal prints on
     * the next line. Blanks after the escape character are a common mistake and are ignored.
     */
    private boolean continuation() {
        char c = s.charAt(i);
        if (c != '\\' && c != '`' && c != '^') return false;
        int end = lineEndAfter(i + 1);
        if (end == -1) return false;
        boolean atEnd = end == s.length();

        if (c == '`' && shell == Shell.POSIX) {
            if (inBackticks || atEnd) return false;
            otherShell = Shell.POWERSHELL;
            return false;
        }
        if (c == '\\' && shell == Shell.POWERSHELL) return false;
        if (c == '^') {
            if (shell == Shell.POWERSHELL || atEnd && blank(i - 1) == 0) return false;
            if (!singleQuotes) { // cmd.exe has no single quotes: with them, only the ^ was adapted for Windows
                otherShell = Shell.CMD;
                return false;
            }
        }
        cutOff |= blankFrom(end);
        i = Math.min(end + 1, s.length());
        skip(shell == Shell.POWERSHELL ? POWERSHELL_PROMPT : PROMPT);
        return true;
    }

    /** Returns the index of the next line end or of the end of the text if only blanks come before it, or -1. */
    private int lineEndAfter(int index) {
        while (blank(index) > 0) index += blank(index);
        return index >= s.length() ? s.length() : s.charAt(index) == '\n' ? index : -1;
    }

    /** Whether there is nothing but blanks and line ends from the index on. */
    private boolean blankFrom(int index) {
        while (index < s.length() && (s.charAt(index) == '\n' || blank(index) > 0)) index += Math.max(blank(index), 1);
        return index >= s.length();
    }

    /** Reads one word, removing the quotes. Leaves the position unchanged if there is no word. */
    private String word() {
        StringBuilder out = new StringBuilder();
        boolean quoted = false;
        boolean query = false;
        int parentheses = 0;

        while (i < s.length()) {
            char c = s.charAt(i);
            char next = i + 1 < s.length() ? s.charAt(i + 1) : 0;

            if (c == '\n' || blank(i) > 0) break;
            if (continuation()) continue;
            if (otherShell != null) break;

            if (c == '@' && out.length() == 0 && looksLike(HERE_STRING)) {
                if (shell == Shell.POSIX) otherShell = Shell.POWERSHELL;
                else hereString(out);
                break;
            } else if (c == '\'') {
                singleQuoted(out);
                quoted = true;
            } else if (c == '"') {
                doubleQuoted(out);
                quoted = true;
            } else if (c == '\\' && shell == Shell.POSIX) {
                out.append(next);
                i += 2;
            } else if (c == '`' && shell == Shell.POWERSHELL) {
                i++;
                backtickEscape(out);
            } else if (c == '$' && next == '\'' && shell == Shell.POSIX) {
                i += 2;
                escapedText(out, '\'');
                quoted = true;
            } else if (c == '$' && next == '"' && shell == Shell.POSIX) {
                i++;
            } else if ((c == '$' || c == '<' || c == '>') && next == '(' && substitution(out)) {
                quoted = true;
            } else if (c == '`') {
                int close = s.indexOf('`', i + 1);
                if (inBackticks || close == -1 || s.substring(i, close).contains("\n")) break;
                out.append(s, i, close + 1);
                i = close + 1;
            } else if (c == '^' && shell == Shell.POSIX && !singleQuotes
                    && (next == '"' ? out.length() == 0 : next != 0 && "&|<>^%".indexOf(next) >= 0)) {
                otherShell = Shell.CMD;
                break;
            } else if (c == '\u00e2' && out.length() == 0 && !quoted && !straightened && startsTypographic()) {
                typographic = true;
                break;
            } else if (c == '|' || (c == '&' || c == ';') && (quoted || !partOfUrl(query))) {
                break;
            } else if (c == '<' || c == '>') {
                Matcher placeholder = PLACEHOLDER.matcher(s).region(i, s.length());
                if (!placeholder.lookingAt()) break;
                out.append(placeholder.group());
                i = placeholder.end();
            } else {
                if (c == '(') {
                    if (out.length() == 0) break;
                    parentheses++;
                } else if (c == ')' && parentheses-- == 0) {
                    break;
                }
                query |= c == '?';
                out.append(c);
                i++;
            }
        }
        i = Math.min(i, s.length());
        return out.toString();
    }

    private void singleQuoted(StringBuilder out) {
        singleQuotes = true;
        while (true) {
            int end = s.indexOf('\'', i + 1);
            if (end == -1) {
                cutOff = true;
                end = s.length();
            }
            out.append(s, i + 1, end);
            i = end + 1;
            if (shell != Shell.POWERSHELL) return;
            if (s.startsWith("\\''", i)) i += 2; // bash writes a quote as '\'', and so does Postman for PowerShell
            else if (!s.startsWith("'", i)) return;
            out.append('\''); // PowerShell writes a quote as ''
        }
    }

    private void doubleQuoted(StringBuilder out) {
        i++;
        while (i < s.length()) {
            char c = s.charAt(i);
            char next = i + 1 < s.length() ? s.charAt(i + 1) : 0;

            if (c == '"') {
                i++;
                if (shell != Shell.POWERSHELL || next != '"') return;
                out.append('"'); // PowerShell writes a quote as ""
                i++;
            } else if (c == '\\' && shell == Shell.POSIX && next != 0 && "\"\\$`\n".indexOf(next) >= 0) {
                // inside double quotes a backslash only escapes these characters
                if (next != '\n') out.append(next);
                i += 2;
            } else if (c == '`' && shell == Shell.POWERSHELL) {
                i++;
                backtickEscape(out);
            } else if (c != '$' || next != '(' || !substitution(out)) {
                out.append(c);
                i++;
            }
        }
        cutOff = true;
    }

    private String quotedCommand() {
        String command = innerString();
        if (command == null) command = jsonString();
        return command != null ? command : word();
    }

    /** Reads \"...\" inside another string, e.g. in {"log": "run \"curl -d \\\"a\\\"\""}, or returns null. */
    private String innerString() {
        int level = backslashesBefore(s, i);
        if (level % 2 == 0) return null;
        int end = i;
        int backslashes;
        do {
            end = s.indexOf(s.charAt(i), end + 1);
            backslashes = end == -1 ? 0 : backslashesBefore(s, end);
        } while (backslashes > level);
        if (backslashes < level) return null;

        String escaped = s.substring(i - level, end + 1);
        i = end + 1;
        return unescapeJson(escaped);
    }

    /** Replaces escapes such as \/ and \" in the text of a JSON string. */
    static String unescapeJson(String text) {
        StringBuilder out = new StringBuilder();
        new CommandLine(text, 0, Shell.POSIX).escapedText(out, '\0');
        return out.toString();
    }

    /** Reads a string that is a value in JSON, e.g. {"curl-command": "curl -d \"a\" ..."}, or returns null. */
    private String jsonString() {
        int before = i - 1;
        while (before >= 0 && Character.isWhitespace(s.charAt(before))) before--;
        if (s.charAt(i) != '"' || before < 0 || ":,[".indexOf(s.charAt(before)) == -1) return null;

        int start = i++;
        StringBuilder out = new StringBuilder();
        escapedText(out, '"');
        int after = i;
        while (after < s.length() && Character.isWhitespace(s.charAt(after))) after++;
        if (!cutOff && (after >= s.length() || ",]}".indexOf(s.charAt(after)) != -1)) return out.toString();
        i = start;
        cutOff = false;
        return null;
    }

    /** Copies $(...), which only the shell could evaluate, as it is. */
    private boolean substitution(StringBuilder out) {
        if (printf(out)) return true;
        if (openSubstitution) return false;
        int depth = 0;
        for (int end = i + 1; end < s.length(); end++) {
            char c = s.charAt(end);
            if (c == '(') depth++;
            if (c == ')' && --depth == 0) {
                out.append(s, i, end + 1);
                i = end + 1;
                return true;
            }
        }
        openSubstitution = true;
        return false;
    }

    /** Evaluates $(printf 'text'), which mitmproxy writes if the text contains control characters such as line ends. */
    private boolean printf(StringBuilder out) {
        if (!s.startsWith("$(printf '", i)) return false;
        CommandLine command = new CommandLine(s, i + "$(printf ".length(), Shell.POSIX);
        String text = command.word();
        Matcher escape = PRINTF_ESCAPE.matcher(text);
        if (!s.startsWith(")", command.i) || !escape.find()) return false;
        // mitmproxy does not escape backslashes, so that others belong to the text
        out.append(escape.replaceAll(m -> String.valueOf((char) Integer.parseInt(m.group(1), 16))));
        i = command.i + 1;
        return true;
    }

    /** Reads a PowerShell here-string: the lines between @" or @' and the same reversed. */
    private void hereString(StringBuilder out) {
        char quote = s.charAt(i + 1);
        i = s.indexOf('\n', i) + 1;
        int end = s.indexOf("\n" + quote + "@", i - 1);
        cutOff |= end == -1;
        if (end == -1) end = s.length();
        while (i < end) {
            char c = s.charAt(i++);
            if (c == '`' && quote == '"') backtickEscape(out);
            else if (c != '\r' || i != end) out.append(c);
        }
        i = Math.min(end + 3, s.length());
    }

    private void backtickEscape(StringBuilder out) {
        if (i >= s.length()) return;
        char c = s.charAt(i++);
        int special = "0abefnrtv".indexOf(c);
        if (c != '\n') out.append(special == -1 ? c : "\0\u0007\b\u001b\f\n\r\t\u000b".charAt(special));
    }

    private static int backslashesBefore(CharSequence text, int index) {
        int count = 0;
        while (index - count > 0 && text.charAt(index - count - 1) == '\\') count++;
        return count;
    }

    /** Reads the inside of a $'...' or JSON string, which have the same escapes, and the closing quote. */
    private void escapedText(StringBuilder out, char quote) {
        while (i < s.length() && s.charAt(i) != quote) {
            char c = s.charAt(i++);
            if (c != '\\' || i >= s.length()) {
                out.append(c);
                continue;
            }

            char escape = s.charAt(i++);
            int simple = "abeEfnrtv\\'\"?".indexOf(escape);
            if (simple != -1) {
                out.append("\u0007\b\u001b\u001b\f\n\r\t\u000b\\'\"?".charAt(simple));
            } else if (Character.digit(escape, 8) != -1) {
                int end = digitsEnd(i - 1, 3, 8);
                out.append((char) (Integer.parseInt(s.substring(i - 1, end), 8) & 0xff));
                i = end;
            } else if (escape == 'c' && i < s.length()) {
                char control = s.charAt(i++);
                out.append((char) (control == '?' ? 0x7f : Character.toUpperCase(control) & 0x1f));
            } else {
                int end = escape == 'x' ? digitsEnd(i, 2, 16) : escape == 'u' ? digitsEnd(i, 4, 16)
                        : escape == 'U' ? digitsEnd(i, 8, 16) : i;
                if (end == i) {
                    if (escape != '/' || quote == '\'') out.append('\\'); // JSON may escape a slash
                    out.append(escape);
                    continue;
                }
                long value = Long.parseLong(s.substring(i, end), 16);
                i = end;
                if (escape == 'x' && !hexIsCharacter) out.append((char) value);
                else appendCodePoint(out, value);
            }
        }
        cutOff |= i >= s.length();
        i++;
    }

    private void appendCodePoint(StringBuilder out, long value) {
        // browsers write characters outside the BMP as a surrogate pair of \\u escapes
        if (value >= 0xD800 && value < 0xDC00 && s.startsWith("\\u", i) && digitsEnd(i + 2, 4, 16) == i + 6) {
            int low = Integer.parseInt(s.substring(i + 2, i + 6), 16);
            if (low >= 0xDC00 && low < 0xE000) {
                value = Character.toCodePoint((char) value, (char) low);
                i += 6;
            }
        }
        if (value >= 0xD800 && value < 0xE000) { // half a pair: bash writes it like any other character
            out.append((char) (0xE0 | value >> 12)).append((char) (0x80 | value >> 6 & 0x3F))
                    .append((char) (0x80 | value & 0x3F));
        } else {
            out.append(toBytes(value > Character.MAX_CODE_POINT ? "\uFFFD" : Character.toString((int) value)));
        }
    }

    private int digitsEnd(int start, int max, int radix) {
        int end = start;
        while (end < s.length() && end < start + max && Character.digit(s.charAt(end), radix) != -1) end++;
        return end;
    }

    /**
     * Whether the unquoted & or ; at the current position belongs to a URL or to form data. A shell would end the
     * command there, but that is hardly what somebody who writes ?a=1&b=2 without quotes wants.
     *
     * @param query whether there is a ? before it in the same word
     */
    private boolean partOfUrl(boolean query) {
        Matcher after = AFTER_SEPARATOR.matcher(s).region(i + 1, s.length());
        if (i == 0 || blank(i - 1) > 0 || s.charAt(i - 1) == '\n' || !after.lookingAt()) return false;
        String following = after.group();
        if (following.equalsIgnoreCase("curl") || following.equalsIgnoreCase("curl.exe")) return false;
        if (following.indexOf('=') > 0) return true;
        return s.charAt(i) == ';' ? following.startsWith("/") : query;
    }

    private record HereDocument(String delimiter, boolean literal, boolean indented) {
    }

    private void readHereDocument(HereDocument document) {
        StringBuilder text = new StringBuilder();
        i++;
        while (i < s.length()) {
            int end = s.indexOf('\n', i);
            if (end == -1) end = s.length();
            int start = i;
            while (document.indented && start < end && s.charAt(start) == '\t') start++;
            String line = s.substring(start, end);
            i = Math.min(end + 1, s.length());
            if (line.stripTrailing().equals(document.delimiter)) {
                stdin = document.literal ? text.toString()
                        : text.toString().replace("\\\n", "").replaceAll("\\\\([\\\\$`])", "$1");
                return;
            }
            text.append(line).append('\n');
        }
        cutOff = true;
        stdin = text.toString();
    }

    /**
     * Windows PowerShell passes quotes on to programs without escaping them, so commands for it contain \" inside
     * their quotes. Newer versions don't need that: there, other quotes are left without a backslash.
     */
    private static String unescapeQuotes(String arg) {
        StringBuilder out = new StringBuilder();
        int backslashes = 0;
        for (int k = 0; k < arg.length(); k++) {
            char c = arg.charAt(k);
            if (c == '"') {
                if (backslashes % 2 == 0) return arg;
                out.setLength(out.length() - backslashes / 2 - 1);
            }
            backslashes = c == '\\' ? backslashes + 1 : 0;
            out.append(c);
        }
        return out.toString();
    }

    // ---- cmd.exe

    private void readCmd() {
        int start = i;
        if (readCmd(false)) return;
        // cmd.exe would stop in the middle of a quoted text. Postman and Swagger UI write such commands: read what they
        // mean, with \" as a quote inside quotes and with quoted text that continues on the next line.
        i = start;
        args.clear();
        cutOff = false;
        readCmd(true);
    }

    /** Returns false if the command does not work in cmd.exe. */
    private boolean readCmd(boolean lenient) {
        // First, as cmd.exe does it: a caret escapes the next character, except inside plain quotes. A caret at the
        // end of a line removes the line end and escapes the character after it.
        StringBuilder line = new StringBuilder();
        BitSet browserQuotes = new BitSet();
        BitSet literal = new BitSet();
        boolean fromBrowser = s.contains("^\"");
        boolean quotes = false;
        boolean caretsInQuotes = false; // Swagger UI starts a body with a caret, a line end and a quote
        boolean query = false;
        ArgumentQuotes argumentQuotes = new ArgumentQuotes();

        while (i < s.length()) {
            char c = s.charAt(i);
            int lineEnd = c == '^' ? lineEndAfter(i + 1) : -1;
            boolean specialBlank = blank(i) > 1;
            // cmd.exe and curl.exe may disagree about where quotes end, as cmd.exe does not know \"
            boolean inArgument = !lenient && !quotes && (specialBlank || "\n|&<>'".indexOf(c) != -1)
                    && argumentQuotes.openAfter(line, literal);

            if (c == '"') {
                if (!lenient) {
                    quotes = !quotes;
                } else if (backslashesBefore(line, line.length()) % 2 == 0) {
                    if (quotes && s.startsWith("\"\"", i)) {
                        line.append(s.charAt(i++)); // "" is a quote inside quotes
                    } else {
                        quotes = !quotes;
                        caretsInQuotes &= quotes;
                    }
                }
            } else if (quotes) {
                if (c == '\n' && !lenient) return false;
                if (lineEnd != -1 && lenient) {
                    i = lineEnd;
                    continue;
                }
                if (caretsInQuotes && c == '^') c = s.charAt(++i);
            } else if (c == '^') {
                if (lineEnd == -1) {
                    i++;
                    if (s.startsWith("\"", i)) browserQuotes.set(line.length());
                } else {
                    i = Math.min(lineEnd + 1, s.length());
                    skip(CMD_PROMPT);
                    if (s.startsWith("\"", i)) {
                        if (!lenient) return false;
                        caretsInQuotes = true;
                    }
                    if (caretsInQuotes || s.startsWith("^\"", i) || blank(i) > 1 && !fromBrowser) continue;
                }
                if (blankFrom(i)) {
                    cutOff = true;
                    break;
                }
                line.append(s.charAt(i++));
                continue;
            } else if (inArgument && c != '\'' && !specialBlank) {
                return false;
            } else if (specialBlank && !inArgument && !fromBrowser) {
                i += blank(i);
                line.append(' ');
                continue;
            } else if (c == '\n') {
                if (!looksLike(OPTION_LINE)) break;
            } else if (c == '|' || c == '&' && !partOfUrl(query)) {
                break;
            } else if (c == '\'' && !inArgument && !fromBrowser && startsWord(line) && s.indexOf('\'', i + 1) != -1) {
                // means nothing to cmd.exe, but whoever writes it wants a quoted text
                int from = line.append('"').length();
                singleQuoted(line);
                literal.set(from, line.length());
                line.append('"');
                continue;
            } else if (c == '<' || c == '>') {
                Matcher placeholder = PLACEHOLDER.matcher(s).region(i, s.length());
                if (placeholder.lookingAt()) {
                    line.append(placeholder.group());
                    i = placeholder.end();
                } else {
                    int digit = line.length() - 1; // 2>nul
                    if (digit > 0 && Character.isDigit(line.charAt(digit)) && line.charAt(digit - 1) == ' ') {
                        line.setLength(digit);
                    }
                    skip(CMD_REDIRECT);
                }
                continue;
            }
            query = c == '?' || query && c != ' ';
            line.append(c);
            i++;
        }
        boolean open = splitWindowsArguments(line, browserQuotes, literal, args);
        cutOff |= open;
        return !open;
    }

    private static boolean startsWord(CharSequence line) {
        return line.length() == 0 || Character.isWhitespace(line.charAt(line.length() - 1));
    }

    /** Follows the quotes in a growing command line by the rules of {@link #splitWindowsArguments}. */
    private static final class ArgumentQuotes {
        private int position;
        private boolean open;

        /** Returns whether the end of the line is inside quotes. The next character must not be a quote or backslash. */
        boolean openAfter(CharSequence line, BitSet literal) {
            int end = line.length();
            int k = Math.min(position, end);
            while (k < end) {
                char c = literal.get(k) ? 0 : line.charAt(k);
                k++;
                if (c == '\\') {
                    int first = k - 1;
                    while (k < end && line.charAt(k) == '\\') k++;
                    if ((k - first) % 2 == 1 && k < end && line.charAt(k) == '"') k++;
                } else if (c == '"') {
                    if (open && k < end && line.charAt(k) == '"') k++;
                    else open = !open;
                }
            }
            position = end;
            return open;
        }
    }

    /**
     * Splits a command line like the C runtime of curl.exe: only double quotes, and backslashes before them, count.
     *
     * @param browserQuotes the quotes that were written as ^"
     * @param literal       characters without a special meaning
     * @return whether the command line ends inside quotes
     */
    private static boolean splitWindowsArguments(CharSequence line, BitSet browserQuotes, BitSet literal, List<String> args) {
        StringBuilder word = new StringBuilder();
        boolean inWord = false;
        boolean inQuotes = false;
        // Browsers write ^" and double every backslash. The C runtime halves only those before a quote, so that a
        // copied \n in JSON reaches the server as \\n. Undo what the browser did instead, to get its original request.
        boolean browser = false;

        for (int k = 0; k < line.length(); k++) {
            char c = line.charAt(k);
            boolean quoteFollows = false;
            if (literal.get(k)) {
                word.append(c);
                continue;
            }
            if (!inQuotes && (c == ' ' || c == '\t' || c == '\n')) {
                if (inWord) args.add(word.toString());
                word.setLength(0);
                inWord = false;
                continue;
            }
            inWord = true;

            if (c == '\\') {
                int count = 1;
                while (k + count < line.length() && line.charAt(k + count) == '\\') count++;
                k += count - 1;
                quoteFollows = k + 1 < line.length() && line.charAt(k + 1) == '"';
                boolean halve = quoteFollows || inQuotes && browser;
                word.append("\\".repeat(halve ? count / 2 : count));
                if (halve && count % 2 == 1) {
                    word.append(quoteFollows ? '"' : '\\');
                    if (quoteFollows) k++;
                }
            } else if (c != '"') {
                word.append(c);
            } else if (inQuotes && k + 1 < line.length() && line.charAt(k + 1) == '"') {
                word.append('"'); // "" is a quote inside quotes
                k++;
            } else {
                inQuotes = !inQuotes;
                if (inQuotes) browser = browserQuotes.get(k);
            }
        }
        if (inWord) args.add(word.toString());
        return inQuotes;
    }

    // ---- helpers

    private boolean looksLike(Pattern pattern) {
        return pattern.matcher(s).region(i, s.length()).lookingAt();
    }

    private void skip(Pattern pattern) {
        Matcher matcher = pattern.matcher(s).region(i, s.length());
        if (matcher.lookingAt()) i = matcher.end();
    }

    /** Whether there is a curly quote or a long dash at the current position, which no working command starts with. */
    private boolean startsTypographic() {
        return i + 2 < s.length() && s.charAt(i + 1) == '\u0080'
                && "\u0093\u0094\u0098\u0099\u009c\u009d".indexOf(s.charAt(i + 2)) >= 0;
    }

    /** Undoes what word processors and chat programs make of the quotes and dashes in a command. */
    private static String straighten(String text) {
        return text.replaceAll("\u00e2\u0080[\u009c\u009d]", "\"")
                .replaceAll("\u00e2\u0080[\u0098\u0099]", "'")
                .replaceAll("(?<=[\\s\u00a0])\u00e2\u0080[\u0093\u0094](?=\\w\\b)", "-")
                .replaceAll("(?<=[\\s\u00a0])\u00e2\u0080[\u0093\u0094]", "--");
    }
}
