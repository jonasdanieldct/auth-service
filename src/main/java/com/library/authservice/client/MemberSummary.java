package com.library.authservice.client;

/**
 * Minimal projection of member-service's {@code MemberResponse} — only the fields this service
 * actually needs, so it isn't tightly bound to member-service's full response shape.
 */
public record MemberSummary(String email) {
}
