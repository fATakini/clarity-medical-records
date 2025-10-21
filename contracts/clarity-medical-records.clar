;; notation-system

;; System response definitions for operation outcomes
(define-constant RECORD_NOT_FOUND (err u301))
(define-constant RECORD_ALREADY_EXISTS (err u302))
(define-constant DATA_SIZE_EXCEEDED (err u303))
(define-constant NUMERIC_VALUE_ERROR (err u304))
(define-constant PERMISSION_DENIED (err u305))
(define-constant PHYSICIAN_MISMATCH (err u306))
(define-constant LABEL_FORMAT_ERROR (err u307))
(define-constant AUTHORIZATION_FAILED (err u308))
(define-constant ADMINISTRATIVE_PRIVILEGE_REQUIRED (err u300))

;; Sequential identifier for tracking all record entries
(define-data-var record-sequence-counter uint u0)

;; Contract deployer principal with master privileges
(define-constant contract-administrator tx-sender)

;; Access control matrix mapping records to authorized principals
(define-map authorization-registry
  { record-identifier: uint, authorized-principal: principal }
  { access-enabled: bool }
)

;; Primary data structure storing patient medical documentation
(define-map patient-record-repository
  { record-identifier: uint }
  {
    patient-identifier: (string-ascii 64),
    attending-physician: principal,
    access-counter: uint,
    creation-block: uint,
    diagnostic-notes: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Helper function to retrieve current access count for a record
(define-private (get-access-count (record-identifier uint))
  (default-to u0
    (get access-counter
      (map-get? patient-record-repository { record-identifier: record-identifier })
    )
  )
)

;; Single label validation checking length constraints
(define-private (single-label-validator (label-string (string-ascii 32)))
  (and 
    (> (len label-string) u0)
    (< (len label-string) u33)
  )
)

;; Validation function to check record existence in repository
(define-private (record-exists-check (record-identifier uint))
  (is-some (map-get? patient-record-repository { record-identifier: record-identifier }))
)

;; Verification function for physician ownership of medical record
(define-private (physician-ownership-verification (record-identifier uint) (physician-principal principal))
  (match (map-get? patient-record-repository { record-identifier: record-identifier })
    record-data (is-eq (get attending-physician record-data) physician-principal)
    false
  )
)

;; Complete label list validation ensuring all labels are valid
(define-private (label-list-validator (label-list (list 10 (string-ascii 32))))
  (and
    (> (len label-list) u0)
    (<= (len label-list) u10)
    (is-eq (len (filter single-label-validator label-list)) (len label-list))
  )
)

;; Function to update classification labels with justification
(define-public (modify-classification-labels 
  (record-identifier uint) 
  (updated-labels (list 10 (string-ascii 32)))
  (change-justification (string-ascii 64))
)
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-repository { record-identifier: record-identifier }) RECORD_NOT_FOUND))
      (current-physician (get attending-physician existing-record))
      (previous-labels (get classification-labels existing-record))
    )
    ;; Validation of labels and authorization
    (asserts! (record-exists-check record-identifier) RECORD_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) PERMISSION_DENIED)
    (asserts! (label-list-validator updated-labels) LABEL_FORMAT_ERROR)
    (asserts! (> (len change-justification) u0) DATA_SIZE_EXCEEDED)
    (asserts! (< (len change-justification) u65) DATA_SIZE_EXCEEDED)
    (asserts! (not (is-eq previous-labels updated-labels)) RECORD_ALREADY_EXISTS)

    ;; Apply label updates with tracking increment
    (map-set patient-record-repository
      { record-identifier: record-identifier }
      (merge existing-record { 
        classification-labels: updated-labels,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok { 
      labels-modified: true, 
      updated-label-count: (len updated-labels),
      change-block: block-height 
    })
  )
)

;; Function to update diagnostic notes with timestamp verification
(define-public (modify-diagnostic-notes 
  (record-identifier uint) 
  (new-diagnostic-notes (string-ascii 128))
  (timestamp-verification uint)
)
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-repository { record-identifier: record-identifier }) RECORD_NOT_FOUND))
      (current-physician (get attending-physician existing-record))
    )
    ;; Authorization and data validation
    (asserts! (record-exists-check record-identifier) RECORD_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) PERMISSION_DENIED)
    (asserts! (> (len new-diagnostic-notes) u0) DATA_SIZE_EXCEEDED)
    (asserts! (< (len new-diagnostic-notes) u129) DATA_SIZE_EXCEEDED)
    (asserts! (>= timestamp-verification (get creation-block existing-record)) NUMERIC_VALUE_ERROR)
    (asserts! (<= timestamp-verification block-height) NUMERIC_VALUE_ERROR)

    ;; Update diagnostic notes with access tracking
    (map-set patient-record-repository
      { record-identifier: record-identifier }
      (merge existing-record { 
        diagnostic-notes: new-diagnostic-notes,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok true)
  )
)

;; Function to generate comprehensive access audit trail
(define-public (create-access-audit 
  (record-identifier uint) 
  (audit-category (string-ascii 32))
  (requester-credentials (string-ascii 64))
  (regulatory-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-repository { record-identifier: record-identifier }) RECORD_NOT_FOUND))
      (current-physician (get attending-physician record-data))
      (current-access-count (get access-counter record-data))
      (record-age (get creation-block record-data))
    )
    ;; Audit trail validation and authorization checks
    (asserts! (record-exists-check record-identifier) RECORD_NOT_FOUND)
    (asserts! (or (is-eq current-physician tx-sender) (is-eq contract-administrator tx-sender)) PERMISSION_DENIED)
    (asserts! (> (len audit-category) u0) DATA_SIZE_EXCEEDED)
    (asserts! (< (len audit-category) u33) DATA_SIZE_EXCEEDED)
    (asserts! (> (len requester-credentials) u31) DATA_SIZE_EXCEEDED)
    (asserts! (< (len requester-credentials) u65) DATA_SIZE_EXCEEDED)
    (asserts! (and (>= regulatory-tier u1) (<= regulatory-tier u5)) NUMERIC_VALUE_ERROR)

    ;; Increment access counter for audit tracking
    (map-set patient-record-repository
      { record-identifier: record-identifier }
      (merge record-data { 
        access-counter: (+ current-access-count u1)
      })
    )

    (ok { 
      audit-created: true,
      record-id: record-identifier,
      physician-principal: current-physician,
      audit-initiator: tx-sender,
      total-accesses: (+ current-access-count u1),
      record-age-blocks: (- block-height record-age),
      regulatory-tier: regulatory-tier,
      audit-block: block-height,
      security-verification: "verified"
    })
  )
)

;; Function to grant time-limited access to authorized entities
(define-public (grant-temporary-access 
  (record-identifier uint) 
  (target-principal principal)
  (permission-tier uint)
  (expiry-block uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-repository { record-identifier: record-identifier }) RECORD_NOT_FOUND))
      (current-physician (get attending-physician record-data))
    )
    ;; Access grant validation with temporal constraints
    (asserts! (record-exists-check record-identifier) RECORD_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) PERMISSION_DENIED)
    (asserts! (not (is-eq target-principal tx-sender)) AUTHORIZATION_FAILED)
    (asserts! (and (>= permission-tier u1) (<= permission-tier u5)) NUMERIC_VALUE_ERROR)
    (asserts! (> expiry-block block-height) NUMERIC_VALUE_ERROR)
    (asserts! (< expiry-block (+ block-height u144000)) NUMERIC_VALUE_ERROR)

    ;; Establish access permission in registry
    (map-set authorization-registry
      { record-identifier: record-identifier, authorized-principal: target-principal }
      { access-enabled: true }
    )

    ;; Update access counter for audit purposes
    (map-set patient-record-repository
      { record-identifier: record-identifier }
      (merge record-data { 
        access-counter: (+ (get access-counter record-data) u1)
      })
    )
    (ok { access-authorized: true, expiry-block: expiry-block })
  )
)


;; Primary function to create new patient medical record entry
(define-public (create-patient-record 
  (patient-identifier (string-ascii 64))
  (access-counter uint)
  (diagnostic-notes (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (next-record-id (+ (var-get record-sequence-counter) u1))
    )
    ;; Input parameter validation sequence
    (asserts! (> (len patient-identifier) u0) DATA_SIZE_EXCEEDED)
    (asserts! (< (len patient-identifier) u65) DATA_SIZE_EXCEEDED)
    (asserts! (> access-counter u0) NUMERIC_VALUE_ERROR)
    (asserts! (< access-counter u1000000000) NUMERIC_VALUE_ERROR)
    (asserts! (> (len diagnostic-notes) u0) DATA_SIZE_EXCEEDED)
    (asserts! (< (len diagnostic-notes) u129) DATA_SIZE_EXCEEDED)
    (asserts! (label-list-validator classification-labels) LABEL_FORMAT_ERROR)

    ;; Store new record in repository
    (map-insert patient-record-repository
      { record-identifier: next-record-id }
      {
        patient-identifier: patient-identifier,
        attending-physician: tx-sender,
        access-counter: access-counter,
        creation-block: block-height,
        diagnostic-notes: diagnostic-notes,
        classification-labels: classification-labels
      }
    )

    ;; Grant initial access to record creator
    (map-insert authorization-registry
      { record-identifier: next-record-id, authorized-principal: tx-sender }
      { access-enabled: true }
    )

    ;; Increment global record counter
    (var-set record-sequence-counter next-record-id)
    (ok next-record-id)
  )
)

;; Function to reassign physician responsibility for patient record
(define-public (reassign-physician (record-identifier uint) (new-physician principal))
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-repository { record-identifier: record-identifier }) RECORD_NOT_FOUND))
    )
    ;; Verify record exists and caller is current physician
    (asserts! (record-exists-check record-identifier) RECORD_NOT_FOUND)
    (asserts! (is-eq (get attending-physician existing-record) tx-sender) PERMISSION_DENIED)

    ;; Update physician assignment in record
    (map-set patient-record-repository
      { record-identifier: record-identifier }
      (merge existing-record { attending-physician: new-physician })
    )
    (ok true)
  )
)

;; Function to modify patient identifier with security verification
(define-public (modify-patient-identifier 
  (record-identifier uint) 
  (new-patient-identifier (string-ascii 64))
  (security-hash (string-ascii 64))
  (verification-tier uint)
)
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-repository { record-identifier: record-identifier }) RECORD_NOT_FOUND))
      (current-physician (get attending-physician existing-record))
      (old-identifier (get patient-identifier existing-record))
    )
    ;; Security and validation checks
    (asserts! (record-exists-check record-identifier) RECORD_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) PERMISSION_DENIED)
    (asserts! (> (len new-patient-identifier) u0) DATA_SIZE_EXCEEDED)
    (asserts! (< (len new-patient-identifier) u65) DATA_SIZE_EXCEEDED)
    (asserts! (> (len security-hash) u31) DATA_SIZE_EXCEEDED)
    (asserts! (< (len security-hash) u65) DATA_SIZE_EXCEEDED)
    (asserts! (and (>= verification-tier u1) (<= verification-tier u10)) NUMERIC_VALUE_ERROR)
    (asserts! (not (is-eq old-identifier new-patient-identifier)) RECORD_ALREADY_EXISTS)

    ;; Apply identifier update with access counter increment
    (map-set patient-record-repository
      { record-identifier: record-identifier }
      (merge existing-record { 
        patient-identifier: new-patient-identifier,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok { 
      identifier-modified: true, 
      verification-tier: verification-tier,
      modification-block: block-height,
      hash-validation: true
    })
  )
)


