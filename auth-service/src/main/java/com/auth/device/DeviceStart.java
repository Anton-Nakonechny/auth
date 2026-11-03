package com.auth.device;

import java.time.Instant;
import java.util.UUID;

/** What the browser sees of a started device login — never Google's device code. */
public record DeviceStart(UUID loginId, String userCode, String verificationUrl, Instant expiresAt, long interval) { }
