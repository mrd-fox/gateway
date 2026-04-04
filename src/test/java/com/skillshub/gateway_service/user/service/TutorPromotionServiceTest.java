package com.skillshub.gateway_service.user.service;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.skillshub.gateway_service.auth.AuthCookieProperties;
import com.skillshub.gateway_service.auth.service.CookieService;
import com.skillshub.gateway_service.user.client.dto.InternalUserResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;

import java.util.Map;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TutorPromotionServiceTest {

    private static final String COOKIE_NAME      = "SKILLSHUB_AUTH";
    private static final String REFRESH_COOKIE_NAME = "SKILLSHUB_AUTH_RT";
    private static final String EXTERNAL_ID      = "user-123";
    private static final String KEYCLOAK_CLIENT_ID = "gateway-service";

    private static final String USER_JSON =
            "{\"id\":\"internal-id\",\"externalId\":\"user-123\",\"firstName\":\"John\"," +
            "\"lastName\":\"Doe\",\"email\":\"john@test.com\",\"active\":true," +
            "\"roles\":[],\"enrolledCourseIds\":[]}";

    @Mock
    private CookieService cookieService;

    @Mock
    private AuthCookieProperties props;

    @Mock
    private KeycloakAdminRoleClient keycloakAdminRoleClient;


    // =========================================================================
    // Authentication guards — no HTTP calls involved, no WireMock needed
    // =========================================================================

    @Nested
    @DisplayName("promoteToTutor() - authentication guards")
    class AuthGuardTests {

        private TutorPromotionService service;

        @BeforeEach
        void setUp() {
            service = new TutorPromotionService(
                    cookieService, props, keycloakAdminRoleClient,
                    WebClient.builder(), "http://localhost:9999"
            );
            ReflectionTestUtils.setField(service, "keycloakTokenUri", "http://localhost:9999/token");
            ReflectionTestUtils.setField(service, "keycloakClientId", KEYCLOAK_CLIENT_ID);
        }

        @Test
        @DisplayName("should return 401 when no auth cookie is present")
        void promoteToTutor_whenNoCookie_shouldReturn401() {
            // Given
            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.post("/api/users/promote-to-tutor").build()
            );
            when(cookieService.extractUserFromCookie(exchange)).thenReturn(Mono.empty());

            // When / Then
            assertThatThrownBy(() -> service.promoteToTutor(exchange).block())
                    .isInstanceOf(ResponseStatusException.class)
                    .extracting(e -> ((ResponseStatusException) e).getStatusCode())
                    .isEqualTo(HttpStatus.UNAUTHORIZED);
        }

        @Test
        @DisplayName("should return 401 when sub claim is blank")
        void promoteToTutor_whenSubClaimBlank_shouldReturn401() {
            // Given
            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.post("/api/users/promote-to-tutor")
                            .cookie(new HttpCookie(COOKIE_NAME, "valid-at"))
                            .build()
            );
            when(cookieService.extractUserFromCookie(exchange))
                    .thenReturn(Mono.just(Map.of("sub", "   ")));

            // When / Then
            assertThatThrownBy(() -> service.promoteToTutor(exchange).block())
                    .isInstanceOf(ResponseStatusException.class)
                    .extracting(e -> ((ResponseStatusException) e).getStatusCode())
                    .isEqualTo(HttpStatus.UNAUTHORIZED);
        }
    }


    // =========================================================================
    // Cookie refresh after promotion — WireMock for backend + Keycloak
    // =========================================================================

    @Nested
    @DisplayName("promoteToTutor() - post-promotion cookie refresh")
    class CookieRefreshTests {

        private WireMockServer wireMock;
        private TutorPromotionService service;

        @BeforeEach
        void setUp() {
            wireMock = new WireMockServer(WireMockConfiguration.wireMockConfig().dynamicPort());
            wireMock.start();

            service = new TutorPromotionService(
                    cookieService, props, keycloakAdminRoleClient,
                    WebClient.builder(),
                    "http://localhost:" + wireMock.port()
            );
            ReflectionTestUtils.setField(service, "keycloakTokenUri",
                    "http://localhost:" + wireMock.port() + "/token");
            ReflectionTestUtils.setField(service, "keycloakClientId", KEYCLOAK_CLIENT_ID);
        }

        @AfterEach
        void tearDown() {
            if (wireMock != null && wireMock.isRunning()) {
                wireMock.stop();
            }
        }

        // ----------------------------------------------------------------
        // Shared helpers
        // ----------------------------------------------------------------

        /** Stubs that are required for every test that reaches the refresh step. */
        private void stubKeycloakAdminAndBackend() {
            when(cookieService.extractUserFromCookie(any()))
                    .thenReturn(Mono.just(Map.of("sub", EXTERNAL_ID)));
            when(keycloakAdminRoleClient.addRealmRoleToUser(eq(EXTERNAL_ID), eq("TUTOR")))
                    .thenReturn(Mono.empty());
            wireMock.stubFor(put(urlPathEqualTo("/api/users/external/" + EXTERNAL_ID))
                    .willReturn(aResponse()
                            .withStatus(200)
                            .withHeader("Content-Type", "application/json")
                            .withBody(USER_JSON)));
        }

        /** Extra props stubs needed only when createRefreshTokenCookie() is called. */
        private void stubPropsForRTCookie() {
            when(props.isCookieSecure()).thenReturn(true);
            when(props.getCookieSameSite()).thenReturn("None");
            when(props.getCookieDomain()).thenReturn("");
        }

        private ResponseCookie buildAccessCookie(String token) {
            return ResponseCookie.from(COOKIE_NAME, token)
                    .httpOnly(true).secure(true).path("/").sameSite("None").maxAge(1800).build();
        }

        // ----------------------------------------------------------------
        // Scenario 1 — RT present, Keycloak returns new AT (no new RT)
        // ----------------------------------------------------------------

        @Test
        @DisplayName("should rewrite SKILLSHUB_AUTH cookie with new access token when RT is valid")
        void promoteToTutor_whenRTPresent_shouldRewriteAuthCookie() {
            // Given
            stubKeycloakAdminAndBackend();
            when(props.getCookieName()).thenReturn(COOKIE_NAME);
            wireMock.stubFor(post(urlEqualTo("/token"))
                    .willReturn(aResponse()
                            .withStatus(200)
                            .withHeader("Content-Type", "application/json")
                            .withBody("{\"access_token\":\"newAT\"}")));
            when(cookieService.createAuthCookie("newAT")).thenReturn(buildAccessCookie("newAT"));

            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.post("/api/users/promote-to-tutor")
                            .cookie(new HttpCookie(COOKIE_NAME, "valid-at"))
                            .cookie(new HttpCookie(REFRESH_COOKIE_NAME, "valid-rt"))
                            .build()
            );

            // When
            InternalUserResponse result = service.promoteToTutor(exchange).block();

            // Then
            assertThat(result).isNotNull();
            assertThat(exchange.getResponse().getCookies()).containsKey(COOKIE_NAME);
            assertThat(exchange.getResponse().getCookies().getFirst(COOKIE_NAME).getValue())
                    .isEqualTo("newAT");

            // Verify form body sent to Keycloak token endpoint
            wireMock.verify(postRequestedFor(urlEqualTo("/token"))
                    .withRequestBody(containing("grant_type=refresh_token"))
                    .withRequestBody(containing("client_id=" + KEYCLOAK_CLIENT_ID))
                    .withRequestBody(containing("refresh_token=valid-rt")));
        }

        // ----------------------------------------------------------------
        // Scenario 2 — RT present, Keycloak returns AT + new RT (rotation)
        // ----------------------------------------------------------------

        @Test
        @DisplayName("should rewrite both AT and RT cookies when Keycloak returns a rotated refresh token")
        void promoteToTutor_whenKeycloakReturnsNewRT_shouldRewriteBothCookies() {
            // Given
            stubKeycloakAdminAndBackend();
            when(props.getCookieName()).thenReturn(COOKIE_NAME);
            stubPropsForRTCookie();
            wireMock.stubFor(post(urlEqualTo("/token"))
                    .willReturn(aResponse()
                            .withStatus(200)
                            .withHeader("Content-Type", "application/json")
                            .withBody("{\"access_token\":\"newAT\",\"refresh_token\":\"newRT\"}")));
            when(cookieService.createAuthCookie("newAT")).thenReturn(buildAccessCookie("newAT"));

            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.post("/api/users/promote-to-tutor")
                            .cookie(new HttpCookie(COOKIE_NAME, "valid-at"))
                            .cookie(new HttpCookie(REFRESH_COOKIE_NAME, "old-rt"))
                            .build()
            );

            // When
            InternalUserResponse result = service.promoteToTutor(exchange).block();

            // Then
            assertThat(result).isNotNull();

            assertThat(exchange.getResponse().getCookies()).containsKey(COOKIE_NAME);
            assertThat(exchange.getResponse().getCookies().getFirst(COOKIE_NAME).getValue())
                    .isEqualTo("newAT");

            assertThat(exchange.getResponse().getCookies()).containsKey(REFRESH_COOKIE_NAME);
            ResponseCookie rtResult = exchange.getResponse().getCookies().getFirst(REFRESH_COOKIE_NAME);
            assertThat(rtResult.getValue()).isEqualTo("newRT");
            assertThat(rtResult.isHttpOnly()).isTrue();
            assertThat(rtResult.getMaxAge().getSeconds()).isEqualTo(7L * 24 * 60 * 60);

            wireMock.verify(postRequestedFor(urlEqualTo("/token")));
        }

        // ----------------------------------------------------------------
        // Scenario 3 — RT present, Keycloak response has no new RT
        // ----------------------------------------------------------------

        @Test
        @DisplayName("should rewrite only AT cookie when Keycloak response contains no refresh_token")
        void promoteToTutor_whenKeycloakResponseHasNoNewRT_shouldRewriteOnlyAuthCookie() {
            // Given
            stubKeycloakAdminAndBackend();
            when(props.getCookieName()).thenReturn(COOKIE_NAME);
            wireMock.stubFor(post(urlEqualTo("/token"))
                    .willReturn(aResponse()
                            .withStatus(200)
                            .withHeader("Content-Type", "application/json")
                            .withBody("{\"access_token\":\"newAT\"}")));
            when(cookieService.createAuthCookie("newAT")).thenReturn(buildAccessCookie("newAT"));

            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.post("/api/users/promote-to-tutor")
                            .cookie(new HttpCookie(COOKIE_NAME, "valid-at"))
                            .cookie(new HttpCookie(REFRESH_COOKIE_NAME, "valid-rt"))
                            .build()
            );

            // When
            InternalUserResponse result = service.promoteToTutor(exchange).block();

            // Then
            assertThat(result).isNotNull();
            assertThat(exchange.getResponse().getCookies()).containsKey(COOKIE_NAME);
            assertThat(exchange.getResponse().getCookies()).doesNotContainKey(REFRESH_COOKIE_NAME);
        }

        // ----------------------------------------------------------------
        // Scenario 4 — No RT cookie in request
        // ----------------------------------------------------------------

        @Test
        @DisplayName("should return user without rewriting cookies when no RT cookie is present in the request")
        void promoteToTutor_whenNoRTCookie_shouldReturnUserWithoutCookieRewrite() {
            // Given
            stubKeycloakAdminAndBackend();
            when(props.getCookieName()).thenReturn(COOKIE_NAME);

            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.post("/api/users/promote-to-tutor")
                            .cookie(new HttpCookie(COOKIE_NAME, "valid-at"))
                            .build()
            );

            // When
            InternalUserResponse result = service.promoteToTutor(exchange).block();

            // Then — promotion succeeds, no cookies written, Keycloak token endpoint not called
            assertThat(result).isNotNull();
            assertThat(exchange.getResponse().getCookies()).doesNotContainKey(COOKIE_NAME);
            assertThat(exchange.getResponse().getCookies()).doesNotContainKey(REFRESH_COOKIE_NAME);
            wireMock.verify(0, postRequestedFor(urlEqualTo("/token")));
        }

        // ----------------------------------------------------------------
        // Scenario 5 — Keycloak rejects RT with 400
        // ----------------------------------------------------------------

        @Test
        @DisplayName("should return user without rewriting cookies when Keycloak rejects RT with 400")
        void promoteToTutor_whenKeycloakRejects400_shouldReturnUserWithoutCookieRewrite() {
            // Given
            stubKeycloakAdminAndBackend();
            when(props.getCookieName()).thenReturn(COOKIE_NAME);
            wireMock.stubFor(post(urlEqualTo("/token"))
                    .willReturn(aResponse()
                            .withStatus(400)
                            .withHeader("Content-Type", "application/json")
                            .withBody("{\"error\":\"invalid_grant\"}")));

            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.post("/api/users/promote-to-tutor")
                            .cookie(new HttpCookie(COOKIE_NAME, "valid-at"))
                            .cookie(new HttpCookie(REFRESH_COOKIE_NAME, "expired-rt"))
                            .build()
            );

            // When
            InternalUserResponse result = service.promoteToTutor(exchange).block();

            // Then — promotion still succeeds despite refresh failure
            assertThat(result).isNotNull();
            assertThat(exchange.getResponse().getCookies()).doesNotContainKey(COOKIE_NAME);
            wireMock.verify(postRequestedFor(urlEqualTo("/token")));
        }

        // ----------------------------------------------------------------
        // Scenario 6 — Keycloak rejects RT with 401
        // ----------------------------------------------------------------

        @Test
        @DisplayName("should return user without rewriting cookies when Keycloak rejects RT with 401")
        void promoteToTutor_whenKeycloakRejects401_shouldReturnUserWithoutCookieRewrite() {
            // Given
            stubKeycloakAdminAndBackend();
            when(props.getCookieName()).thenReturn(COOKIE_NAME);
            wireMock.stubFor(post(urlEqualTo("/token"))
                    .willReturn(aResponse()
                            .withStatus(401)
                            .withHeader("Content-Type", "application/json")
                            .withBody("{\"error\":\"unauthorized\"}")));

            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.post("/api/users/promote-to-tutor")
                            .cookie(new HttpCookie(COOKIE_NAME, "valid-at"))
                            .cookie(new HttpCookie(REFRESH_COOKIE_NAME, "invalid-rt"))
                            .build()
            );

            // When
            InternalUserResponse result = service.promoteToTutor(exchange).block();

            // Then — promotion still succeeds despite refresh failure
            assertThat(result).isNotNull();
            assertThat(exchange.getResponse().getCookies()).doesNotContainKey(COOKIE_NAME);
            wireMock.verify(postRequestedFor(urlEqualTo("/token")));
        }

        // ----------------------------------------------------------------
        // Scenario 7 — Keycloak 200 but access_token absent from body
        // ----------------------------------------------------------------

        @Test
        @DisplayName("should return user without rewriting cookies when Keycloak response is missing access_token")
        void promoteToTutor_whenKeycloakResponseMissingAccessToken_shouldReturnUserWithoutCookieRewrite() {
            // Given
            stubKeycloakAdminAndBackend();
            when(props.getCookieName()).thenReturn(COOKIE_NAME);
            wireMock.stubFor(post(urlEqualTo("/token"))
                    .willReturn(aResponse()
                            .withStatus(200)
                            .withHeader("Content-Type", "application/json")
                            .withBody("{\"refresh_token\":\"newRT\"}")));

            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.post("/api/users/promote-to-tutor")
                            .cookie(new HttpCookie(COOKIE_NAME, "valid-at"))
                            .cookie(new HttpCookie(REFRESH_COOKIE_NAME, "valid-rt"))
                            .build()
            );

            // When
            InternalUserResponse result = service.promoteToTutor(exchange).block();

            // Then
            assertThat(result).isNotNull();
            assertThat(exchange.getResponse().getCookies()).doesNotContainKey(COOKIE_NAME);
        }

        // ----------------------------------------------------------------
        // Scenario 8 — Domain attribute on RT cookie when configured
        // ----------------------------------------------------------------

        @Test
        @DisplayName("should set Domain attribute on RT cookie when cookieDomain is configured")
        void promoteToTutor_whenDomainConfigured_shouldSetDomainOnRTCookie() {
            // Given
            stubKeycloakAdminAndBackend();
            when(props.getCookieName()).thenReturn(COOKIE_NAME);
            when(props.isCookieSecure()).thenReturn(true);
            when(props.getCookieSameSite()).thenReturn("None");
            when(props.getCookieDomain()).thenReturn(".skillshub.io");
            wireMock.stubFor(post(urlEqualTo("/token"))
                    .willReturn(aResponse()
                            .withStatus(200)
                            .withHeader("Content-Type", "application/json")
                            .withBody("{\"access_token\":\"newAT\",\"refresh_token\":\"newRT\"}")));
            when(cookieService.createAuthCookie("newAT")).thenReturn(
                    ResponseCookie.from(COOKIE_NAME, "newAT")
                            .httpOnly(true).secure(true).path("/")
                            .sameSite("None").domain(".skillshub.io").maxAge(1800).build()
            );

            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.post("/api/users/promote-to-tutor")
                            .cookie(new HttpCookie(COOKIE_NAME, "valid-at"))
                            .cookie(new HttpCookie(REFRESH_COOKIE_NAME, "valid-rt"))
                            .build()
            );

            // When
            InternalUserResponse result = service.promoteToTutor(exchange).block();

            // Then
            assertThat(result).isNotNull();
            ResponseCookie rtCookie = exchange.getResponse().getCookies().getFirst(REFRESH_COOKIE_NAME);
            assertThat(rtCookie).isNotNull();
            assertThat(rtCookie.getDomain()).isEqualTo(".skillshub.io");
            assertThat(rtCookie.toString()).contains("Domain=.skillshub.io");
        }
    }
}
