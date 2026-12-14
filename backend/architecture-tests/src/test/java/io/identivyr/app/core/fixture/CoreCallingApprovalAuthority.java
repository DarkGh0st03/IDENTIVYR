package io.identivyr.app.core.fixture;

import io.identivyr.app.approvalauthority.ApprovalAuthorityApplication;

/** Test fixture: core code that illegally reaches into the Approval Authority runtime. */
public final class CoreCallingApprovalAuthority {

    public Class<?> illegal() {
        return ApprovalAuthorityApplication.class;
    }
}
