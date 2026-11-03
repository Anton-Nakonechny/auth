package com.auth.google;

import java.time.Duration;

/** Google's {@code /device/code} reply. {@code deviceCode} is a secret that never leaves the server. */
public record DeviceAuthorization(String deviceCode, String userCode, String verificationUrl, Duration expiresIn, Duration interval) { }
