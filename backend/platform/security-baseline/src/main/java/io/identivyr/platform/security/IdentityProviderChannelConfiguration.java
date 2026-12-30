package io.identivyr.platform.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** The channel to the administrative identity provider, for the runtimes that let people in. */
@Configuration(proxyBeanMethods = false)
public class IdentityProviderChannelConfiguration {

    @Bean
    IdentityProviderChannel identityProviderChannel(@Value("${" + IdentityProviderChannel.CA_FILE + ":}") String caFile,
            @Value("${" + IdentityProviderChannel.PLAIN_HTTP + ":}") String plainHttp) {
        return new IdentityProviderChannel(caFile, plainHttp);
    }
}
