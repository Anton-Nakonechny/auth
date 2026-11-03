package com.auth.client;

import java.time.Clock;
import java.util.List;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.autoconfigure.web.client.RestClientAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.web.client.RestClient;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.ServerResponse;

/** Active only in a servlet web app with {@code auth.client.base-url} set. */
@AutoConfiguration(after = RestClientAutoConfiguration.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "auth.client", name = "base-url")
@EnableConfigurationProperties(AuthClientProperties.class)
public class AuthClientAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public AuthClient authClient(AuthClientProperties properties, ObjectProvider<RestClient.Builder> restClientBuilder) {
        return new AuthClient(properties.baseUrl(), properties.cacheTtl(), properties.timeout(),
                restClientBuilder.getIfAvailable(RestClient::builder), Clock.systemUTC());
    }

    @Bean
    public FilterRegistrationBean<BearerAuthFilter> bearerAuthFilter(AuthClient authClient) {
        var registration = new FilterRegistrationBean<>(new BearerAuthFilter(authClient));
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 100);
        return registration;
    }

    @Bean
    public WebMvcConfigurer authClientArgumentResolvers() {
        return new WebMvcConfigurer() {
            @Override
            public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
                resolvers.add(new CurrentUserArgumentResolver());
            }
        };
    }

    @Bean
    @ConditionalOnProperty(prefix = "auth.client.proxy", name = "enabled", havingValue = "true")
    public RouterFunction<ServerResponse> authProxyRoutes(AuthClientProperties properties,
                                                          ObjectProvider<RestClient.Builder> restClientBuilder, AuthClient authClient) {
        return new AuthProxy(properties, restClientBuilder.getIfAvailable(RestClient::builder), authClient).routes();
    }
}
