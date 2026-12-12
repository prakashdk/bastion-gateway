package com.platform.gateway.audit.api;

import com.platform.gateway.audit.api.dto.AuditEventDto;
import com.platform.gateway.audit.api.dto.AuditQueryFilterDto;
import java.util.List;

public interface AuditFacade {

    /**
     * Records a structured audit event and returns the persisted event snapshot.
     */
    AuditEventDto recordEvent(AuditEventDto event);

    /**
     * Queries audit events matching the supplied tenant-scoped filter criteria.
     */
    List<AuditEventDto> findEvents(AuditQueryFilterDto filter);
}