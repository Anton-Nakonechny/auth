package com.auth.google;

/** One poll of Google's token endpoint for a pending device login. */
public sealed interface DeviceResult {

    record Pending() implements DeviceResult { }

    record SlowDown() implements DeviceResult { }

    record Denied() implements DeviceResult { }

    record Expired() implements DeviceResult { }

    record Success(GoogleIdentity identity) implements DeviceResult { }
}
