package com.skillshub.gateway_service.user.service;

import com.skillshub.gateway_service.auth.AuthCookieProperties;
import com.skillshub.gateway_service.auth.service.CookieService;
import com.skillshub.gateway_service.user.client.dto.InternalUserResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

@Slf4j
@Service
public class TutorPromotionService {

    private static final String ROLE_TUTOR = "TUTOR";
    private static final String REFRESH_COOKIE_SUFFIX = "_RT";

    // Single partial-update endpoint in User-Service (apply only provided fields)
    private static final String BACKEND_UPDATE_BY_EXTERNAL_ID_PATH = "/api/users/external/{externalId}";
    public static final String REFRESH_TOKEN = "refresh_token";
    public static final String GRANT_TYPE = "grant_type";
    public static final String CLIENT_ID = "client_id";
    public static final String ACCESS_TOKEN = "access_token";

    private final CookieService cookieService;
    private final AuthCookieProperties props;
    private final KeycloakAdminRoleClient keycloakAdminRoleClient;
    private final WebClient backendClient;
    private final WebClient keycloakClient;

    @Value("${spring.security.oauth2.client.provider.keycloak.token-uri}")
    private String keycloakTokenUri;

    @Value("${spring.security.oauth2.client.registration.keycloak.client-id}")
    private String keycloakClientId;

    public TutorPromotionService(
            CookieService cookieService,
            AuthCookieProperties props,
            KeycloakAdminRoleClient keycloakAdminRoleClient,
            WebClient.Builder webClientBuilder,
            @Value("${app.backend.base-url}") String backendBaseUrl
    ) {
        this.cookieService = cookieService;
        this.props = props;
        this.keycloakAdminRoleClient = keycloakAdminRoleClient;
        this.keycloakClient = webClientBuilder.clone().build();
        this.backendClient = webClientBuilder.clone().baseUrl(backendBaseUrl).build();
    }

    public Mono<InternalUserResponse> promoteToTutor(ServerWebExchange exchange) {
        AtomicBoolean keycloakRoleAssigned = new AtomicBoolean(false);

        return cookieService.extractUserFromCookie(exchange)
                .switchIfEmpty(Mono.error(new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Unauthorized")))
                .flatMap(claims -> {
                    String externalId = asString(claims.get("sub"));
                    if (externalId == null || externalId.isBlank()) {
                        return Mono.error(new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Unauthorized"));
                    }

                    return keycloakAdminRoleClient.addRealmRoleToUser(externalId, ROLE_TUTOR)
                            .doOnSuccess(v -> keycloakRoleAssigned.set(true))
                            .then(updateAddTutorRoleInUserService(externalId)) // <-- returns InternalUserResponse
                            .switchIfEmpty(Mono.error(new ResponseStatusException(
                                    HttpStatus.BAD_GATEWAY,
                                    "USER_SERVICE: empty response on update"
                            )))
                            .onErrorResume(err -> {
                                log.error("Promotion failed: externalId={}, role={}", externalId, ROLE_TUTOR, err);

                                if (keycloakRoleAssigned.get()) {
                                    return keycloakAdminRoleClient.removeRealmRoleFromUser(externalId, ROLE_TUTOR)
                                            .doOnError(rollbackErr -> log.warn(
                                                    "Rollback failed: externalId={}, role={}",
                                                    externalId,
                                                    ROLE_TUTOR,
                                                    rollbackErr
                                            ))
                                            .onErrorResume(rollbackErr -> Mono.empty())
                                            .then(Mono.error(mapDownstreamError(err)));
                                } else {
                                    return Mono.error(mapDownstreamError(err));
                                }
                            })
                            .flatMap(userResponse -> refreshAndRewriteCookie(exchange, userResponse));
                });
    }

    private Mono<InternalUserResponse> refreshAndRewriteCookie(ServerWebExchange exchange, InternalUserResponse userResponse) {
        String refreshCookieName = props.getCookieName() + REFRESH_COOKIE_SUFFIX;
        var rtCookie = exchange.getRequest().getCookies().getFirst(refreshCookieName);

        if (rtCookie == null || rtCookie.getValue().isBlank()) {
            log.warn("⚠️ Post-promotion cookie refresh skipped: no RT cookie found");
            return Mono.just(userResponse);
        }

        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add(GRANT_TYPE, REFRESH_TOKEN);
        form.add(CLIENT_ID, keycloakClientId);
        form.add(REFRESH_TOKEN, rtCookie.getValue());

        return keycloakClient.post()
                .uri(URI.create(keycloakTokenUri))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .accept(MediaType.APPLICATION_JSON)
                .bodyValue(form)
                .exchangeToMono(resp -> {
                    if (resp.statusCode().is2xxSuccessful()) {
                        return resp.bodyToMono(new ParameterizedTypeReference<Map<String, Object>>() {});
                    }
                    return resp.createException().flatMap(Mono::error);
                })
                .flatMap(tokenResponse -> {
                    String newAccessToken = (String) tokenResponse.get(ACCESS_TOKEN);
                    String newRefreshToken = (String) tokenResponse.get(REFRESH_TOKEN);

                    if (newAccessToken == null || newAccessToken.isBlank()) {
                        log.warn("⚠️ Post-promotion cookie refresh: empty access_token in Keycloak response");
                        return Mono.just(userResponse);
                    }

                    exchange.getResponse().addCookie(cookieService.createAuthCookie(newAccessToken));

                    if (newRefreshToken != null && !newRefreshToken.isBlank()) {
                        exchange.getResponse().addCookie(createRefreshTokenCookie(refreshCookieName, newRefreshToken));
                    }

                    log.info("✅ Post-promotion JWT cookie refreshed (TUTOR role now in cookie)");
                    return Mono.just(userResponse);
                })
                .onErrorResume(err -> {
                    log.warn("⚠️ Post-promotion cookie refresh failed (promotion still valid, user must re-login). reason={}", err.getMessage());
                    return Mono.just(userResponse);
                });
    }

    // TODO: extraire dans TokenRefreshService partagé
    // si d'autres services ont besoin du même mécanisme
    private ResponseCookie createRefreshTokenCookie(String refreshCookieName, String refreshToken) {
        ResponseCookie.ResponseCookieBuilder builder =
                ResponseCookie.from(refreshCookieName, refreshToken)
                        .httpOnly(true)
                        .secure(props.isCookieSecure())
                        .path("/")
                        .sameSite(props.getCookieSameSite())
                        .maxAge(7 * 24 * 60 * 60);

        if (props.getCookieDomain() != null && !props.getCookieDomain().isBlank()) {
            builder.domain(props.getCookieDomain());
        }

        return builder.build();
    }

    private Mono<InternalUserResponse> updateAddTutorRoleInUserService(String externalId) {
        Map<String, Object> payload = Map.of("rolesToAdd", new String[]{ROLE_TUTOR});

        return backendClient.put()
                .uri(BACKEND_UPDATE_BY_EXTERNAL_ID_PATH, externalId)
                .contentType(MediaType.APPLICATION_JSON)
                .accept(MediaType.APPLICATION_JSON)
                .bodyValue(payload)
                .exchangeToMono(resp -> {
                    if (resp.statusCode().is2xxSuccessful()) {
                        return resp.bodyToMono(InternalUserResponse.class);
                    } else if (resp.statusCode() == HttpStatus.NOT_FOUND) {
                        return Mono.error(new ResponseStatusException(
                                HttpStatus.NOT_FOUND,
                                "USER_SERVICE: user not found for externalId=" + externalId
                        ));
                    } else {
                        return resp.createException().flatMap(Mono::error);
                    }
                });
    }

    private RuntimeException mapDownstreamError(Throwable err) {
        if (err instanceof ResponseStatusException rse) {
            return rse;
        } else {
            return new ResponseStatusException(
                    HttpStatus.BAD_GATEWAY,
                    "GATEWAY: promotion failed (downstream error)"
            );
        }
    }

    private String asString(Object value) {
        return value == null ? null : String.valueOf(value);
    }
}
