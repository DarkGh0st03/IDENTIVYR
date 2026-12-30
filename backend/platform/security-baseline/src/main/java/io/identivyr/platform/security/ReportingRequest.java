package io.identivyr.platform.security;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.util.Map;
import java.util.function.Consumer;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.client.ClientHttpRequest;
import org.springframework.http.client.ClientHttpResponse;

/** A request that tells somebody why it could not be sent, before its caller turns the reason into an error of its own. */
record ReportingRequest(ClientHttpRequest request, Consumer<IOException> failed) implements ClientHttpRequest {

    @Override
    public ClientHttpResponse execute() throws IOException {
        try {
            return request.execute();
        } catch (IOException e) {
            failed.accept(e);
            throw e;
        }
    }

    @Override
    public OutputStream getBody() throws IOException {
        return request.getBody();
    }

    @Override
    public HttpMethod getMethod() {
        return request.getMethod();
    }

    @Override
    public URI getURI() {
        return request.getURI();
    }

    @Override
    public Map<String, Object> getAttributes() {
        return request.getAttributes();
    }

    @Override
    public HttpHeaders getHeaders() {
        return request.getHeaders();
    }
}
