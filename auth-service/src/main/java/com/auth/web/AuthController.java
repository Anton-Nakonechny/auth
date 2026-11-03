package com.auth.web;

import java.util.Optional;
import java.util.function.Predicate;

import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.auth.device.DeviceLoginService;
import com.auth.device.DeviceStart;
import com.auth.device.PollOutcome;
import com.auth.token.TokenService;
import com.auth.web.dto.ErrorResponse;
import com.auth.web.dto.MeResponse;
import com.auth.web.dto.PollRequest;
import com.auth.web.dto.PollStatusResponse;
import com.auth.web.dto.RefreshRequest;
import com.auth.web.dto.TokenPairResponse;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private static final String BEARER = "Bearer ";

    private final DeviceLoginService devices;
    private final TokenService tokens;

    public AuthController(DeviceLoginService devices, TokenService tokens) {
        this.devices = devices;
        this.tokens = tokens;
    }

    @PostMapping("/device/start")
    public DeviceStart start() {
        return devices.start();
    }

    @PostMapping("/device/poll")
    public ResponseEntity<?> poll(@Valid @RequestBody PollRequest request) {
        return switch (devices.poll(request.loginId())) {
            case PollOutcome.Waiting waiting -> ResponseEntity.status(HttpStatus.ACCEPTED)
                    .body(new PollStatusResponse(waiting.status(), waiting.interval()));
            case PollOutcome.Gone gone -> ResponseEntity.status(HttpStatus.GONE).body(new ErrorResponse(gone.message()));
            case PollOutcome.LoggedIn loggedIn -> ResponseEntity.ok(TokenPairResponse.of(loggedIn.session()));
        };
    }

    @PostMapping("/refresh")
    public TokenPairResponse refresh(@Valid @RequestBody RefreshRequest request) {
        return tokens.refresh(request.refreshToken())
                .map(TokenPairResponse::of)
                .orElseThrow(UnauthorizedException::new);
    }

    @GetMapping("/me")
    public MeResponse me(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization) {
        return bearer(authorization)
                .flatMap(tokens::resolveAccess)
                .map(MeResponse::of)
                .orElseThrow(UnauthorizedException::new);
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization) {
        bearer(authorization).ifPresent(tokens::logout);
    }

    private static Optional<String> bearer(String authorization) {
        return Optional.ofNullable(authorization)
                .filter(header -> header.startsWith(BEARER))
                .map(header -> header.substring(BEARER.length()).trim())
                .filter(Predicate.not(String::isEmpty));
    }
}
