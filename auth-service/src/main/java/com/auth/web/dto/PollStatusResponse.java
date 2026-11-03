package com.auth.web.dto;

/** 202 body while a device login waits: {@code status} is {@code pending} or {@code slow_down}. */
public record PollStatusResponse(String status, long interval) { }
