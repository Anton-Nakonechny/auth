package com.auth.web.dto;

import java.util.UUID;

public record UserView(UUID id, String email) { }
