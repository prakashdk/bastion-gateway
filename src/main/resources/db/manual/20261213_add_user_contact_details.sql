ALTER TABLE users
    ADD COLUMN IF NOT EXISTS email VARCHAR(320),
    ADD COLUMN IF NOT EXISTS phone_number VARCHAR(32);

UPDATE users AS user_record
SET email = (
    SELECT identity_record.identifier
    FROM user_identities AS identity_record
    WHERE identity_record.user_id = user_record.id
      AND identity_record.tenant_id = user_record.tenant_id
      AND identity_record.provider IN ('EMAIL_PASSWORD', 'EMAIL_OTP')
    ORDER BY
        CASE identity_record.provider
            WHEN 'EMAIL_PASSWORD' THEN 0
            ELSE 1
        END,
        identity_record.verified DESC,
        identity_record.created_at
    LIMIT 1
)
WHERE user_record.email IS NULL
  AND EXISTS (
      SELECT 1
      FROM user_identities AS identity_record
      WHERE identity_record.user_id = user_record.id
        AND identity_record.tenant_id = user_record.tenant_id
        AND identity_record.provider IN ('EMAIL_PASSWORD', 'EMAIL_OTP')
  );

UPDATE users AS user_record
SET phone_number = (
    SELECT identity_record.identifier
    FROM user_identities AS identity_record
    WHERE identity_record.user_id = user_record.id
      AND identity_record.tenant_id = user_record.tenant_id
      AND identity_record.provider IN ('PHONE_PASSWORD', 'PHONE_OTP')
    ORDER BY
        identity_record.verified DESC,
        identity_record.created_at
    LIMIT 1
)
WHERE user_record.phone_number IS NULL
  AND EXISTS (
      SELECT 1
      FROM user_identities AS identity_record
      WHERE identity_record.user_id = user_record.id
        AND identity_record.tenant_id = user_record.tenant_id
        AND identity_record.provider IN ('PHONE_PASSWORD', 'PHONE_OTP')
  );
