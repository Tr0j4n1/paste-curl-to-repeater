package burp;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** The multipart body that curl builds from -F, --form and --form-string. */
final class MultipartForm {

    /** The content types curl derives from file names. */
    private static final Map<String, String> CONTENT_TYPES = Map.of(
            "gif", "image/gif", "jpg", "image/jpeg", "jpeg", "image/jpeg", "png", "image/png", "svg", "image/svg+xml",
            "txt", "text/plain", "htm", "text/html", "html", "text/html", "pdf", "application/pdf",
            "xml", "application/xml");

    private static final class Part {
        String name;
        String content = "";
        String fileName;
        String type;
        /** Path of the file that holds the content, or null. */
        String file;
        final List<String> headers = new ArrayList<>();
        /** The parts of a nested multipart, or null. */
        List<Part> parts;
    }

    private final List<Part> parts = new ArrayList<>();
    private final Deque<List<Part>> open = new ArrayDeque<>(List.of(parts));
    private final Function<String, String> files;
    private final List<String> warnings;

    /**
     * @param files returns the content to use for a file name
     */
    MultipartForm(Function<String, String> files, List<String> warnings) {
        this.files = files;
        this.warnings = warnings;
    }

    boolean isEmpty() {
        return parts.isEmpty();
    }

    /** Adds a "name=content" field exactly as given. */
    void addString(String field) {
        int equals = field.indexOf('=');
        if (equals == -1) return;
        Part part = new Part();
        part.content = field.substring(equals + 1);
        add(part, field.substring(0, equals));
    }

    /** Adds a field in the syntax of curl's --form option. */
    void add(String field) {
        int equals = field.indexOf('=');
        if (equals == -1) return;
        String name = field.substring(0, equals);
        Reader reader = new Reader(field, equals + 1);

        if (field.startsWith("(", equals + 1)) { // starts a nested multipart, which =) ends
            Part part = reader.part('\0');
            part.parts = new ArrayList<>();
            add(part, name);
            open.push(part.parts);
        } else if (field.equals("=)")) {
            if (open.size() > 1) open.pop();
        } else if (field.startsWith("@", equals + 1)) {
            List<Part> uploads = new ArrayList<>();
            do {
                reader.position++; // the @ or the comma
                Part part = reader.part(',');
                String path = part.content;
                if (part.fileName == null) part.fileName = path.substring(1 + Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\')));
                if (!path.equals("-")) part.file = path;
                part.content = files.apply(path);
                uploads.add(part);
            } while (reader.at(','));

            Part group = uploads.get(0);
            if (uploads.size() > 1) {
                group = new Part();
                group.parts = uploads;
            }
            add(group, name);
        } else {
            boolean file = field.startsWith("<", equals + 1);
            if (file) reader.position++;
            Part part = reader.part('\0');
            if (file) {
                part.file = part.content;
                part.content = files.apply(part.content);
            }
            add(part, name);
        }
    }

    private void add(Part part, String name) {
        if (!name.isEmpty()) part.name = name;
        open.peek().add(part);
    }

    /** Returns the body for a request with this content type. */
    String encode(String contentType, String boundary) {
        return encode(parts, contentType, boundary);
    }

    private static String encode(List<Part> parts, String contentType, String boundary) {
        boolean formData = contentType.toLowerCase().matches("multipart/form-data(?:[;\\s].*)?");
        StringBuilder out = new StringBuilder();
        int nested = 0;
        for (Part part : parts) {
            String type = part.type != null ? part.type : defaultType(part);
            String content = part.content;
            if (part.parts != null) {
                String innerBoundary = "-".repeat(++nested) + boundary; // must not start like the outer one
                content = encode(part.parts, type, innerBoundary);
                type += "; boundary=" + innerBoundary;
            }

            out.append("--").append(boundary).append("\r\n");
            if (formData || part.name != null || part.fileName != null) {
                out.append("Content-Disposition: ").append(formData ? "form-data" : "attachment");
                if (part.name != null) out.append("; name=\"").append(escape(part.name)).append('"');
                if (part.fileName != null) out.append("; filename=\"").append(escape(part.fileName)).append('"');
                out.append("\r\n");
            }
            if (type != null) out.append("Content-Type: ").append(type).append("\r\n");
            for (String header : part.headers) out.append(header).append("\r\n");
            out.append("\r\n").append(content).append("\r\n");
        }
        return out.append("--").append(boundary).append("--\r\n").toString();
    }

    private static String defaultType(Part part) {
        if (part.parts != null) return "multipart/mixed";
        String type = typeOf(part.fileName);
        if (type == null) type = typeOf(part.file);
        if (part.fileName == null) return "text/plain".equals(type) ? null : type;
        return type == null && part.file != null ? "application/octet-stream" : type;
    }

    private static String typeOf(String fileName) {
        return fileName == null ? null : CONTENT_TYPES.get(fileName.substring(fileName.lastIndexOf('.') + 1).toLowerCase());
    }

    private static String escape(String name) {
        return name.replace("\"", "%22").replace("\r", "%0D").replace("\n", "%0A");
    }

    /** Reads content;type=...;filename=... the way curl does. */
    private final class Reader {
        private final String s;
        private int position;

        Reader(String s, int position) {
            this.s = s;
            this.position = position;
        }

        boolean at(char c) {
            return position < s.length() && s.charAt(position) == c;
        }

        /** Reads one part, up to the separator between several files. */
        Part part(char separator) {
            Part part = new Part();
            skipBlanks();
            part.content = word(separator);
            int typeStart = -1; // while reading a type: parameters such as ;charset=utf-8 belong to it
            while (at(';')) {
                position++;
                skipBlanks();
                if (typeStart == -1 && next("type=")) {
                    skipBlanks();
                    typeStart = position;
                    while (position < s.length() && "()<>@,;:\\\"[]?=\r\n ".indexOf(s.charAt(position)) == -1) position++;
                    part.type = s.substring(typeStart, position);
                } else if (next("filename=")) {
                    typeStart = -1;
                    skipBlanks();
                    part.fileName = word(separator);
                } else if (next("headers=")) {
                    typeStart = -1;
                    if (at('@') || at('<')) {
                        position++;
                        skipBlanks();
                        warnings.add("Headers for a form field come from the file " + CurlParser.show(word(separator))
                                + ", which was not read.");
                    } else {
                        skipBlanks();
                        part.headers.add(word(separator));
                    }
                } else if (next("encoder=")) {
                    typeStart = -1;
                    warnings.add("The encoding of a form field was left out: " + CurlParser.show(word(separator)));
                } else if (typeStart != -1) {
                    while (position < s.length() && !at(';') && !at(separator)) position++;
                    part.type = s.substring(typeStart, position).stripTrailing();
                } else {
                    word(separator); // curl skips unknown settings too
                }
            }
            return part;
        }

        private boolean next(String prefix) {
            if (!s.regionMatches(true, position, prefix, 0, prefix.length())) return false;
            position += prefix.length();
            return true;
        }

        private void skipBlanks() {
            while (at(' ') || at('\t')) position++;
        }

        /** Reads a value in double quotes, or up to the next semicolon or separator. */
        private String word(char separator) {
            int start = position;
            if (at('"')) {
                StringBuilder out = new StringBuilder();
                for (position++; position < s.length(); position++) {
                    char c = s.charAt(position);
                    if (c == '"') {
                        while (position < s.length() && !at(';') && !at(separator)) position++;
                        return out.toString();
                    }
                    if (c == '\\' && (s.startsWith("\\", position + 1) || s.startsWith("\"", position + 1))) {
                        c = s.charAt(++position);
                    }
                    out.append(c);
                }
                position = start; // no closing quote: not a quoted value
            }
            while (position < s.length() && !at(';') && !at(separator)) position++;
            int end = position;
            while (end > start && (s.charAt(end - 1) == ' ' || s.charAt(end - 1) == '\t')) end--;
            return s.substring(start, end);
        }
    }
}
