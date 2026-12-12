package com.platform.gateway.audit.application;

import com.platform.gateway.audit.api.dto.AuditQueryFilterDto;
import com.platform.gateway.audit.domain.model.AuditRecord;
import java.util.List;

public interface AuditLogStore {

    /**
     * Persists an immutable audit record and returns the stored record.
     */
    AuditRecord save(AuditRecord record);

    /**
     * Queries persisted audit records matching the supplied filter.
     */
    List<AuditRecord> query(AuditQueryFilterDto filter);
}