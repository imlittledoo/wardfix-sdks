package wardfix.sdk;

import java.nio.charset.StandardCharsets;

/** The answer of one of your proxy endpoints. It comes from the server and is not signed with your release key. */
public record ProxyResponse(int status, String contentType, byte[] body) {
    public String text() {
        return new String(body, StandardCharsets.UTF_8);
    }

    @Override
    public String toString() {
        return "ProxyResponse[status=" + status + ", contentType=" + contentType + ", " + body.length + " bytes]";
    }
}
