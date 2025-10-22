;; Claims Investigation Fraud Detection Platform
;; Surveillance coordination and evidence management for investigation firms

(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u102))
(define-constant err-invalid-input (err u103))

(define-map investigations
  { investigation-id: uint }
  {
    claim-id: (string-ascii 50),
    claimant-name: (string-ascii 100),
    claim-amount: uint,
    initiated-date: uint,
    status: (string-ascii 30),
    investigator: principal,
    fraud-score: uint
  }
)

(define-map surveillance-records
  { surveillance-id: uint }
  {
    investigation-id: uint,
    surveillance-type: (string-ascii 50),
    location: (string-ascii 100),
    date-conducted: uint,
    findings: (string-ascii 200),
    coordinator: principal
  }
)

(define-map background-checks
  { check-id: uint }
  {
    investigation-id: uint,
    subject-name: (string-ascii 100),
    check-type: (string-ascii 50),
    completed-date: uint,
    red-flags: uint,
    investigator: principal
  }
)

(define-map statement-analyses
  { statement-id: uint }
  {
    investigation-id: uint,
    statement-date: uint,
    inconsistencies: uint,
    credibility-score: uint,
    analyst: principal,
    verified: bool
  }
)

(define-map evidence-documents
  { evidence-id: uint }
  {
    investigation-id: uint,
    document-type: (string-ascii 50),
    description: (string-ascii 200),
    uploaded-date: uint,
    verified: bool,
    uploaded-by: principal
  }
)

(define-map authorized-investigators { investigator: principal } { active: bool })

(define-data-var investigation-nonce uint u0)
(define-data-var surveillance-nonce uint u0)
(define-data-var check-nonce uint u0)
(define-data-var statement-nonce uint u0)
(define-data-var evidence-nonce uint u0)

(define-public (authorize-investigator (investigator principal))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (ok (map-set authorized-investigators { investigator: investigator } { active: true }))
  )
)

(define-public (create-investigation (claim-id (string-ascii 50)) (claimant-name (string-ascii 100)) (claim-amount uint))
  (let ((investigation-id (var-get investigation-nonce)))
    (asserts! (is-authorized tx-sender) err-unauthorized)
    (var-set investigation-nonce (+ investigation-id u1))
    (ok (map-set investigations
      { investigation-id: investigation-id }
      {
        claim-id: claim-id,
        claimant-name: claimant-name,
        claim-amount: claim-amount,
        initiated-date: stacks-block-height,
        status: "active",
        investigator: tx-sender,
        fraud-score: u0
      }
    ))
  )
)

(define-public (update-fraud-score (investigation-id uint) (new-score uint))
  (let ((investigation (unwrap! (map-get? investigations { investigation-id: investigation-id }) err-not-found)))
    (asserts! (is-authorized tx-sender) err-unauthorized)
    (asserts! (<= new-score u100) err-invalid-input)
    (ok (map-set investigations
      { investigation-id: investigation-id }
      (merge investigation { fraud-score: new-score })
    ))
  )
)

(define-public (add-surveillance (investigation-id uint) (surveillance-type (string-ascii 50)) (location (string-ascii 100)) (findings (string-ascii 200)))
  (let ((surveillance-id (var-get surveillance-nonce)))
    (asserts! (is-authorized tx-sender) err-unauthorized)
    (var-set surveillance-nonce (+ surveillance-id u1))
    (ok (map-set surveillance-records
      { surveillance-id: surveillance-id }
      {
        investigation-id: investigation-id,
        surveillance-type: surveillance-type,
        location: location,
        date-conducted: stacks-block-height,
        findings: findings,
        coordinator: tx-sender
      }
    ))
  )
)

(define-public (submit-background-check (investigation-id uint) (subject-name (string-ascii 100)) (check-type (string-ascii 50)) (red-flags uint))
  (let ((check-id (var-get check-nonce)))
    (asserts! (is-authorized tx-sender) err-unauthorized)
    (var-set check-nonce (+ check-id u1))
    (ok (map-set background-checks
      { check-id: check-id }
      {
        investigation-id: investigation-id,
        subject-name: subject-name,
        check-type: check-type,
        completed-date: stacks-block-height,
        red-flags: red-flags,
        investigator: tx-sender
      }
    ))
  )
)

(define-public (analyze-statement (investigation-id uint) (inconsistencies uint) (credibility-score uint))
  (let ((statement-id (var-get statement-nonce)))
    (asserts! (is-authorized tx-sender) err-unauthorized)
    (asserts! (<= credibility-score u100) err-invalid-input)
    (var-set statement-nonce (+ statement-id u1))
    (ok (map-set statement-analyses
      { statement-id: statement-id }
      {
        investigation-id: investigation-id,
        statement-date: stacks-block-height,
        inconsistencies: inconsistencies,
        credibility-score: credibility-score,
        analyst: tx-sender,
        verified: false
      }
    ))
  )
)

(define-public (verify-statement (statement-id uint))
  (let ((statement (unwrap! (map-get? statement-analyses { statement-id: statement-id }) err-not-found)))
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (ok (map-set statement-analyses
      { statement-id: statement-id }
      (merge statement { verified: true })
    ))
  )
)

(define-public (upload-evidence (investigation-id uint) (document-type (string-ascii 50)) (description (string-ascii 200)))
  (let ((evidence-id (var-get evidence-nonce)))
    (asserts! (is-authorized tx-sender) err-unauthorized)
    (var-set evidence-nonce (+ evidence-id u1))
    (ok (map-set evidence-documents
      { evidence-id: evidence-id }
      {
        investigation-id: investigation-id,
        document-type: document-type,
        description: description,
        uploaded-date: stacks-block-height,
        verified: false,
        uploaded-by: tx-sender
      }
    ))
  )
)

(define-public (verify-evidence (evidence-id uint))
  (let ((evidence (unwrap! (map-get? evidence-documents { evidence-id: evidence-id }) err-not-found)))
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (ok (map-set evidence-documents
      { evidence-id: evidence-id }
      (merge evidence { verified: true })
    ))
  )
)

(define-public (close-investigation (investigation-id uint))
  (let ((investigation (unwrap! (map-get? investigations { investigation-id: investigation-id }) err-not-found)))
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (ok (map-set investigations
      { investigation-id: investigation-id }
      (merge investigation { status: "closed" })
    ))
  )
)

(define-read-only (get-investigation (investigation-id uint))
  (map-get? investigations { investigation-id: investigation-id })
)

(define-read-only (get-surveillance (surveillance-id uint))
  (map-get? surveillance-records { surveillance-id: surveillance-id })
)

(define-read-only (get-background-check (check-id uint))
  (map-get? background-checks { check-id: check-id })
)

(define-read-only (get-statement-analysis (statement-id uint))
  (map-get? statement-analyses { statement-id: statement-id })
)

(define-read-only (get-evidence (evidence-id uint))
  (map-get? evidence-documents { evidence-id: evidence-id })
)

(define-read-only (is-authorized (investigator principal))
  (default-to false (get active (map-get? authorized-investigators { investigator: investigator })))
)

(define-read-only (get-investigation-count)
  (ok (var-get investigation-nonce))
)
