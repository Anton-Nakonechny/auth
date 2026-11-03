package com.auth.token;

import com.auth.user.AppUser;

/** A freshly issued token pair and the user it belongs to (device login or refresh). */
public record Session(TokenPair tokens, AppUser user) { }
