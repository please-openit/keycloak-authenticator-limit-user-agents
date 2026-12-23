package it.pleaseopen.authenticator.limituseragent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.List;
import java.util.Map;
import java.util.ServiceLoader;

import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;
import org.mockito.ArgumentCaptor;

/** Several expressions are separated by "##", as Keycloak stores them. */
class LimitUserAgentAuthenticatorTest {

    private static final String FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
    private static final String CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
    private static final String IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";

    private final LimitUserAgentAuthenticatorFactory factory = new LimitUserAgentAuthenticatorFactory();

    @ParameterizedTest
    @ValueSource(strings = {FIREFOX, CHROME, IPHONE, "custom FIREFOX build"})
    void acceptsTheBrowsersByDefault(String userAgent) {
        assertAccepted(null, List.of(userAgent));
        assertAccepted(Map.of(), List.of(userAgent));
    }

    @ParameterizedTest
    @ValueSource(strings = {"curl/8.7.1", "python-requests/2.32", ""})
    void refusesTheOtherClientsByDefault(String userAgent) {
        assertRefused(null, List.of(userAgent));
        assertRefused(Map.of(), List.of(userAgent));
    }

    @ParameterizedTest(name = "{1} accepted by {0}")
    @CsvSource({
            "^MyApp/, MyApp/2.1",
            "^MyApp/##^Other/, Other/1.0",
            // The expression is searched anywhere in the header, unless it is anchored.
            "App, MyApp/2.1",
    })
    void acceptsAListedExpression(String allowed, String userAgent) {
        assertAccepted(Map.of("Allowed user-agents", allowed), List.of(userAgent));
    }

    @ParameterizedTest(name = "{1} refused by {0}")
    @CsvSource({"^MyApp/, Fake MyApp/2.1", "^MyApp/, myapp/2.1", "^MyApp/##^Other/, Firefox/140.0"})
    void refusesAnyOtherValue(String allowed, String userAgent) {
        assertRefused(Map.of("Allowed user-agents", allowed), List.of(userAgent));
    }

    @Test
    void refusesARequestWithoutUserAgent() {
        assertRefused(null, List.of());
    }

    @Test
    void declaresItsConfiguration() {
        List<ProviderConfigProperty> properties = factory.getConfigProperties();
        assertEquals(1, properties.size());
        assertEquals("Allowed user-agents", properties.get(0).getName());
        assertEquals(ProviderConfigProperty.MULTIVALUED_STRING_TYPE, properties.get(0).getType());
        assertEquals(LimitUserAgentAuthenticatorFactory.DEFAULT_VALUE, properties.get(0).getDefaultValue());
    }

    @Test
    void isRegistered() {
        assertEquals("POIT-auth-allow-user-agent", factory.getId());
        assertTrue(ServiceLoader.load(AuthenticatorFactory.class).stream()
                .anyMatch(provider -> provider.type().equals(LimitUserAgentAuthenticatorFactory.class)));
    }

    /**
     * Reflection is used because the compiler does not catch an API change when Maven reuses
     * classes compiled against another Keycloak version.
     */
    @Test
    void implementsEveryAbstractMethod() {
        for (Class<?> type : List.of(LimitUserAgentAuthenticator.class, LimitUserAgentAuthenticatorFactory.class)) {
            for (Method method : type.getMethods()) {
                assertFalse(Modifier.isAbstract(method.getModifiers()), () -> "Not implemented: " + method);
            }
        }
    }

    private void assertAccepted(Map<String, String> config, List<String> userAgents) {
        AuthenticationFlowContext context = authenticate(config, userAgents);
        verify(context).success();
        verify(context, never()).failure(any(), any(), any(), any());
    }

    private void assertRefused(Map<String, String> config, List<String> userAgents) {
        AuthenticationFlowContext context = authenticate(config, userAgents);
        ArgumentCaptor<AuthenticationFlowError> error = ArgumentCaptor.forClass(AuthenticationFlowError.class);
        ArgumentCaptor<Response> response = ArgumentCaptor.forClass(Response.class);
        verify(context).failure(error.capture(), response.capture(), any(), any());
        verify(context, never()).success();
        assertEquals(AuthenticationFlowError.ACCESS_DENIED, error.getValue());
        assertEquals(400, response.getValue().getStatus());
    }

    /** A null configuration is an execution that was never configured. */
    private AuthenticationFlowContext authenticate(Map<String, String> config, List<String> userAgents) {
        AuthenticationFlowContext context = mock(AuthenticationFlowContext.class, RETURNS_DEEP_STUBS);
        when(context.getHttpRequest().getHttpHeaders().getRequestHeader("User-Agent")).thenReturn(userAgents);
        AuthenticatorConfigModel model = null;
        if (config != null) {
            model = new AuthenticatorConfigModel();
            model.setConfig(config);
        }
        when(context.getAuthenticatorConfig()).thenReturn(model);
        factory.create(mock(KeycloakSession.class)).authenticate(context);
        return context;
    }
}
