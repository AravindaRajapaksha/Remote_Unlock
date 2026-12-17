package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

/**
 * Structured HTTP error returned by the PhoneKey backend API.
 */
public final class BackendApiException extends Exception {

    private final int httpStatusCode;
    private final String errorCode;
    private final String serverMessage;

    public BackendApiException(
            int httpStatusCode,
            @NonNull String errorCode,
            @NonNull String serverMessage,
            @Nullable Throwable cause
    ) {
        super("[" + errorCode + "] " + serverMessage + " (HTTP " + httpStatusCode + ")", cause);
        this.httpStatusCode = httpStatusCode;
        this.errorCode = errorCode;
        this.serverMessage = serverMessage;
    }

    public int getHttpStatusCode() { return httpStatusCode; }
    @NonNull public String getErrorCode() { return errorCode; }
    @NonNull public String getServerMessage() { return serverMessage; }
}
