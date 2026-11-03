package com.auth.client;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurationExcludeFilter;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.web.client.RestClientAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.FilterType;
import org.springframework.stereotype.Controller;
import org.springframework.web.servlet.function.RouterFunction;

import static org.assertj.core.api.Assertions.assertThat;

class AuthClientAutoConfigurationTest {

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(RestClientAutoConfiguration.class, AuthClientAutoConfiguration.class));

    @Test
    void autoConfiguration_noBaseUrl_registersNothing() {
        runner.run(context -> {
            assertThat(context).doesNotHaveBean(AuthClient.class);
            assertThat(context).doesNotHaveBean(FilterRegistrationBean.class);
            assertThat(context).doesNotHaveBean(RouterFunction.class);
        });
    }

    @Test
    void autoConfiguration_baseUrlOnly_registersClientAndFilterButNoProxy() {
        runner.withPropertyValues("auth.client.base-url=http://localhost:9997").run(context -> {
            assertThat(context).hasSingleBean(AuthClient.class);
            assertThat(context).hasSingleBean(FilterRegistrationBean.class);
            assertThat(context).doesNotHaveBean(RouterFunction.class);
        });
    }

    @Test
    void autoConfiguration_proxyEnabled_registersProxy() {
        runner.withPropertyValues("auth.client.base-url=http://localhost:9997", "auth.client.proxy.enabled=true")
                .run(context -> assertThat(context).hasSingleBean(RouterFunction.class));
    }

    @Test
    void autoConfiguration_appScanningComAuthClientWithProxyDisabled_registersNoProxy() {
        runner.withUserConfiguration(AppScanningComAuthClient.class)
                .withPropertyValues("auth.client.base-url=http://localhost:9997")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.getBeansWithAnnotation(Controller.class)).isEmpty();
                    assertThat(context).doesNotHaveBean(RouterFunction.class);
                });
    }

    /** A consumer whose @SpringBootApplication sits in {@code com} or {@code com.auth}, so its scan covers the library. */
    @Configuration(proxyBeanMethods = false)
    @ComponentScan(basePackageClasses = AuthClient.class, excludeFilters = {
            @ComponentScan.Filter(type = FilterType.CUSTOM, classes = AutoConfigurationExcludeFilter.class),
            @ComponentScan.Filter(type = FilterType.REGEX, pattern = "com\\.auth\\.client\\.(consumer\\..*|.*Test.*)")})
    static class AppScanningComAuthClient { }
}
