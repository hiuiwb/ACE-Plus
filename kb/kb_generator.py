"""
Synthetic Knowledge Base Generator.
Produces a timestamped knowledge base K (Equation 1) as a CSV of fact-interval pairs.
Domain: hospital with doctors, patients, billing clerks, PHI records, consents.

Covers all policy rules in policy.json:
  - GDPR Art 15 (right of access)
  - GDPR Art 17 (right to erasure)
  - GDPR Art 18 (right to restriction)
  - HIPAA Minimum Necessary
  - HIPAA Authorization (§164.508)
"""
import pandas as pd
import random
from datetime import datetime, timedelta


def generate_kb(num_doctors=50, num_patients=5000, num_bclerks=10,
                num_controllers=5, num_dpos=3,
                sim_start="2025-01-01", sim_end="2026-01-01", seed=42, out_path=None):
    random.seed(seed)
    facts = []
    kb_id = 0

    base_date = datetime.strptime(sim_start, "%Y-%m-%d")
    end_date = datetime.strptime(sim_end, "%Y-%m-%d")
    sim_days = (end_date - base_date).days

    # --- Attribute categories ---
    general_attrs = ["patient_name", "date_of_birth"]
    clinical_attrs = ["blood_pressure", "heart_rate", "diagnosis_code",
                      "treatment_plan", "doctor_notes"]
    lab_attrs = ["blood_panel_results", "urinalysis", "biopsy_report"]
    billing_attrs = ["insurance_provider", "home_address",
                     "billing_amount", "credit_card_last4"]

    def add(category, name, arg1, arg2=None, arg3=None, start=sim_start, end=sim_end):
        nonlocal kb_id
        facts.append(dict(kb_id=kb_id, category=category, fact_name=name,
                          arg1=arg1, arg2=arg2, arg3=arg3,
                          start_date=start, end_date=end))
        kb_id += 1

    def rand_date(earliest_offset=0, latest_offset=None):
        """Return a random date within the simulation window."""
        if latest_offset is None:
            latest_offset = sim_days
        offset = random.randint(earliest_offset, min(latest_offset, sim_days))
        return base_date + timedelta(days=offset)

    # ══════════════════════════════════════════════════════════════════
    # 1. Core roles
    # ══════════════════════════════════════════════════════════════════
    for i in range(num_doctors):
        add("CORE", "has_role", f"doc_{i}", "doctor")
    for i in range(num_patients):
        add("CORE", "has_role", f"pat_{i}", "patient")
    for i in range(num_bclerks):
        add("CORE", "has_role", f"bclerk_{i}", "billing_clerk")

    # Controllers & DPOs (needed for GDPR duty obligations)
    for i in range(num_controllers):
        add("CORE", "has_role", f"controller_{i}", "controller")
    for i in range(num_dpos):
        add("CORE", "has_role", f"dpo_{i}", "data_protection_officer")

    def rand_controller():
        return f"controller_{random.randint(0, num_controllers - 1)}"

    # Role → allowed attribute types (HIPAA Minimum Necessary)
    for attr in general_attrs + clinical_attrs + lab_attrs:
        add("CORE", "role_can_access_type", "doctor", attr)
    for attr in general_attrs + billing_attrs:
        add("CORE", "role_can_access_type", "billing_clerk", attr)

    # ══════════════════════════════════════════════════════════════════
    # 2. Admissions & PHI records
    # ══════════════════════════════════════════════════════════════════
    phi_counter = 0
    admission_records = []

    for pat_idx in range(num_patients):
        pat_id = f"pat_{pat_idx}"
        num_admissions = random.randint(1, 3)
        for _ in range(num_admissions):
            doc_id = f"doc_{random.randint(0, num_doctors - 1)}"
            phi_id = f"phi_rec_{phi_counter}"
            phi_counter += 1

            start_offset = random.randint(0, 300)
            duration = random.randint(2, 14)
            admit = base_date + timedelta(days=start_offset)
            discharge = admit + timedelta(days=duration)
            admit_s = admit.strftime("%Y-%m-%d")
            discharge_s = discharge.strftime("%Y-%m-%d")

            add("CORE", "is_doctor_of", doc_id, pat_id, start=admit_s, end=discharge_s)
            add("CORE", "is_phi", phi_id)
            add("CORE", "owns_phi_record", pat_id, phi_id)

            for attr in general_attrs:
                add("CORE", "has_attribute", phi_id, attr)
            for attr in random.sample(clinical_attrs, random.randint(1, len(clinical_attrs))):
                add("CORE", "has_attribute", phi_id, attr)
            for attr in random.sample(lab_attrs, random.randint(0, len(lab_attrs))):
                add("CORE", "has_attribute", phi_id, attr)
            for attr in random.sample(billing_attrs, random.randint(1, len(billing_attrs))):
                add("CORE", "has_attribute", phi_id, attr)

            admission_records.append(dict(doctor=doc_id, patient=pat_id, phi=phi_id,
                                          admit=admit, discharge=discharge))

    total_phi = phi_counter

    # ══════════════════════════════════════════════════════════════════
    # 3. GDPR consent states
    # ══════════════════════════════════════════════════════════════════
    purposes = ["diagnosis", "billing", "research", "marketing"]
    for pat_idx in range(num_patients):
        pat_id = f"pat_{pat_idx}"
        for p in purposes:
            if p in ("diagnosis", "billing"):
                add("CONSENT", "has_unrestricted_status", pat_id, p)
            else:
                if random.random() > 0.6:
                    add("CONSENT", "has_unrestricted_status", pat_id, p)
                else:
                    add("CONSENT", "has_restriction", pat_id, p)

    # ══════════════════════════════════════════════════════════════════
    # 4. PHI record properties (for GDPR & HIPAA constraints)
    # ══════════════════════════════════════════════════════════════════

    # Processing purposes assigned to each PHI record
    processing_purposes = ["diagnosis", "billing", "research", "public_health",
                           "legal_obligation", "archiving", "marketing"]
    for phi_idx in range(total_phi):
        phi_id = f"phi_rec_{phi_idx}"
        # Every record has diagnosis + billing; others are random
        for p in ["diagnosis", "billing"]:
            add("PHI_PROP", "processing_purpose", phi_id, p)
        for p in random.sample(["research", "public_health", "legal_obligation",
                                "archiving", "marketing"], random.randint(0, 2)):
            add("PHI_PROP", "processing_purpose", phi_id, p)

    # ~5% of PHI records are publicly accessible (Art 17(2))
    for phi_idx in range(total_phi):
        if random.random() < 0.05:
            add("PHI_PROP", "is_public_data", f"phi_rec_{phi_idx}", "true")

    # ~8% of PHI records have been internationally transferred (Art 15(2))
    for phi_idx in range(total_phi):
        if random.random() < 0.08:
            add("PHI_PROP", "has_international_transfer", f"phi_rec_{phi_idx}", "true")

    # ~3% of PHI records contain third-party data (Art 15(4) constraint)
    for phi_idx in range(total_phi):
        if random.random() < 0.03:
            add("PHI_PROP", "contains_third_party_data", f"phi_rec_{phi_idx}", "true")

    # ~2% of PHI records are psychotherapy notes (HIPAA §164.508(a)(2))
    psych_note_records = []
    for phi_idx in range(total_phi):
        if random.random() < 0.02:
            add("PHI_PROP", "is_psychotherapy_note", f"phi_rec_{phi_idx}", "true")
            psych_note_records.append(phi_idx)

    # ══════════════════════════════════════════════════════════════════
    # 5. HIPAA authorization status
    # ══════════════════════════════════════════════════════════════════
    # Each patient may have valid authorizations for specific purposes
    auth_purposes = ["treatment", "payment", "healthcare_operations",
                     "research", "marketing"]
    for pat_idx in range(num_patients):
        pat_id = f"pat_{pat_idx}"
        # Treatment/payment/ops authorizations are almost always present
        for p in ["treatment", "payment", "healthcare_operations"]:
            add("HIPAA", "has_valid_authorization", pat_id, p)
        # Research authorization: ~40%
        if random.random() < 0.4:
            add("HIPAA", "has_valid_authorization", pat_id, "research")
        # Marketing authorization: ~10%
        if random.random() < 0.1:
            add("HIPAA", "has_valid_authorization", pat_id, "marketing")

    # ══════════════════════════════════════════════════════════════════
    # 6. GDPR Art 15 — Subject access requests & duty fulfilment
    # ══════════════════════════════════════════════════════════════════
    # ~10% of patients file a subject access request
    sar_patients = random.sample(range(num_patients), int(num_patients * 0.10))
    for pat_idx in sar_patients:
        pat_id = f"pat_{pat_idx}"
        req_date = rand_date(30, sim_days - 60)
        req_s = req_date.strftime("%Y-%m-%d")
        end_s = sim_end

        add("GDPR_ART15", "access_request", pat_id, rand_controller(),
            start=req_s, end=end_s)

        # Duty fulfilment: ~85% fulfilled within 30 days
        if random.random() < 0.85:
            fulfil_days = random.randint(1, 28)
            fulfil_date = (req_date + timedelta(days=fulfil_days)).strftime("%Y-%m-%d")
            add("DUTY", "confirm_processing", rand_controller(), pat_id,
                start=fulfil_date, end=end_s)
            add("DUTY", "provide_data_access", rand_controller(), pat_id,
                start=fulfil_date, end=end_s)
            add("DUTY", "provide_processing_info", rand_controller(), pat_id,
                start=fulfil_date, end=end_s)
        else:
            # Late or missing fulfilment — ~10% late, ~5% never
            if random.random() < 0.67:
                fulfil_days = random.randint(35, 90)
                fulfil_date = (req_date + timedelta(days=fulfil_days)).strftime("%Y-%m-%d")
                add("DUTY", "confirm_processing", rand_controller(), pat_id,
                    start=fulfil_date, end=end_s)
                add("DUTY", "provide_data_access", rand_controller(), pat_id,
                    start=fulfil_date, end=end_s)
                add("DUTY", "provide_processing_info", rand_controller(), pat_id,
                    start=fulfil_date, end=end_s)
            # else: no fulfilment at all — violation

    # ~3% of patients file a data copy request
    copy_patients = random.sample(range(num_patients), int(num_patients * 0.03))
    for pat_idx in copy_patients:
        pat_id = f"pat_{pat_idx}"
        req_date = rand_date(30, sim_days - 60)
        req_s = req_date.strftime("%Y-%m-%d")
        end_s = sim_end

        add("GDPR_ART15", "copy_request", pat_id, rand_controller(),
            start=req_s, end=end_s)

        if random.random() < 0.88:
            fulfil_days = random.randint(1, 28)
            fulfil_date = (req_date + timedelta(days=fulfil_days)).strftime("%Y-%m-%d")
            add("DUTY", "provide_copy", rand_controller(), pat_id,
                start=fulfil_date, end=end_s)
        else:
            if random.random() < 0.5:
                fulfil_days = random.randint(35, 90)
                fulfil_date = (req_date + timedelta(days=fulfil_days)).strftime("%Y-%m-%d")
                add("DUTY", "provide_copy", rand_controller(), pat_id,
                    start=fulfil_date, end=end_s)

    # ~2% of patients with international transfers request safeguard info
    intl_patients = [phi_idx for phi_idx in range(total_phi)
                     if random.random() < 0.02]
    for phi_idx in intl_patients:
        # Look up the patient who owns this record (approximate: use phi_idx mod patients)
        pat_id = f"pat_{phi_idx % num_patients}"
        req_date = rand_date(60, sim_days - 60)
        req_s = req_date.strftime("%Y-%m-%d")
        end_s = sim_end

        add("GDPR_ART15", "transfer_info_request", pat_id, rand_controller(),
            start=req_s, end=end_s)

        if random.random() < 0.80:
            fulfil_days = random.randint(1, 28)
            fulfil_date = (req_date + timedelta(days=fulfil_days)).strftime("%Y-%m-%d")
            add("DUTY", "provide_safeguards_info", rand_controller(), pat_id,
                start=fulfil_date, end=end_s)

    # ══════════════════════════════════════════════════════════════════
    # 7. GDPR Art 17 — Erasure requests & duty fulfilment
    # ══════════════════════════════════════════════════════════════════
    # ~5% of patients file an erasure request
    erasure_patients = random.sample(range(num_patients), int(num_patients * 0.05))
    for pat_idx in erasure_patients:
        pat_id = f"pat_{pat_idx}"
        req_date = rand_date(60, sim_days - 90)
        req_s = req_date.strftime("%Y-%m-%d")
        end_s = sim_end

        add("GDPR_ART17", "erasure_request", pat_id, rand_controller(),
            start=req_s, end=end_s)

        # ~20% of erasure requests involve public data
        if random.random() < 0.20:
            add("GDPR_ART17", "erasure_request_public_data", pat_id,
                rand_controller(), start=req_s, end=end_s)

        # ~15% have an erasure exemption (legal obligation, public health, etc.)
        if random.random() < 0.15:
            exempt_purpose = random.choice(["legal_obligation", "public_health",
                                            "archiving", "legal_claims",
                                            "freedom_of_expression"])
            add("GDPR_ART17", "erasure_exempt", pat_id, exempt_purpose,
                start=req_s, end=end_s)
        else:
            # Duty: acknowledge
            if random.random() < 0.90:
                ack_days = random.randint(1, 14)
                ack_date = (req_date + timedelta(days=ack_days)).strftime("%Y-%m-%d")
                add("DUTY", "acknowledge_erasure", rand_controller(), pat_id,
                    start=ack_date, end=end_s)

            # Duty: delete data
            if random.random() < 0.82:
                del_days = random.randint(5, 28)
                del_date = (req_date + timedelta(days=del_days)).strftime("%Y-%m-%d")
                add("DUTY", "delete_data", rand_controller(), pat_id,
                    start=del_date, end=end_s)
            else:
                if random.random() < 0.5:
                    del_days = random.randint(35, 90)
                    del_date = (req_date + timedelta(days=del_days)).strftime("%Y-%m-%d")
                    add("DUTY", "delete_data", rand_controller(), pat_id,
                        start=del_date, end=end_s)
                # else: never deleted — critical violation

    # Public data erasure → duty to notify third-party controllers
    for pat_idx in erasure_patients:
        pat_id = f"pat_{pat_idx}"
        # Check if this patient had a public-data erasure request (probabilistic)
        if random.random() < 0.20:
            req_date = rand_date(60, sim_days - 90)
            if random.random() < 0.75:
                notify_days = random.randint(5, 25)
                notify_date = (req_date + timedelta(days=notify_days)).strftime("%Y-%m-%d")
                add("DUTY", "notify_third_party_controllers", rand_controller(),
                    pat_id, start=notify_date, end=sim_end)

    # ══════════════════════════════════════════════════════════════════
    # 8. GDPR Art 18 — Restriction requests & duty fulfilment
    # ══════════════════════════════════════════════════════════════════
    # ~4% of patients file a restriction request
    restriction_patients = random.sample(range(num_patients), int(num_patients * 0.04))
    for pat_idx in restriction_patients:
        pat_id = f"pat_{pat_idx}"
        req_date = rand_date(60, sim_days - 90)
        req_s = req_date.strftime("%Y-%m-%d")
        end_s = sim_end

        add("GDPR_ART18", "restriction_request", pat_id, rand_controller(),
            start=req_s, end=end_s)

        # Duty: restrict processing — ~88% on time
        if random.random() < 0.88:
            restrict_days = random.randint(1, 28)
            restrict_date = (req_date + timedelta(days=restrict_days)).strftime("%Y-%m-%d")
            add("DUTY", "restrict_processing", rand_controller(), pat_id,
                start=restrict_date, end=end_s)

            # Mark the patient's records as restricted
            add("GDPR_ART18", "restriction_active", pat_id, start=restrict_date, end=end_s)

            # Some restricted records still get processed (with exempt basis)
            if random.random() < 0.30:
                basis = random.choice(["consent", "legal_claims",
                                       "rights_protection", "public_interest"])
                add("GDPR_ART18", "restricted_processing_basis", pat_id, basis,
                    start=restrict_date, end=end_s)

            # ~60% of restrictions are later lifted with notification
            if random.random() < 0.60:
                lift_days = random.randint(30, 180)
                lift_date = req_date + timedelta(days=lift_days)
                if lift_date < end_date:
                    lift_s = lift_date.strftime("%Y-%m-%d")
                    add("GDPR_ART18", "restriction_lifted", pat_id,
                        rand_controller(), start=lift_s, end=end_s)

                    # Duty: inform data subject before lifting — ~85% comply
                    if random.random() < 0.85:
                        inform_days = random.randint(0, 3)
                        inform_date = (lift_date - timedelta(days=inform_days)).strftime("%Y-%m-%d")
                        add("DUTY", "inform_data_subject_restriction_lift",
                            rand_controller(), pat_id,
                            start=inform_date, end=end_s)
        else:
            # Late restriction
            if random.random() < 0.6:
                restrict_days = random.randint(35, 60)
                restrict_date = (req_date + timedelta(days=restrict_days)).strftime("%Y-%m-%d")
                add("DUTY", "restrict_processing", rand_controller(), pat_id,
                    start=restrict_date, end=end_s)

    # ══════════════════════════════════════════════════════════════════
    # 9. HIPAA — Minimum Necessary disclosure events
    # ══════════════════════════════════════════════════════════════════
    disclosure_purposes = ["treatment", "payment", "healthcare_operations",
                           "research", "legal", "compliance"]
    # Generate disclosure events from admissions
    for rec in random.sample(admission_records, min(2000, len(admission_records))):
        doc_id = rec["doctor"]
        pat_id = rec["patient"]
        phi_id = rec["phi"]
        disclose_date = rec["admit"] + timedelta(days=random.randint(0, 5))
        disclose_s = disclose_date.strftime("%Y-%m-%d")
        end_s = sim_end
        purpose = random.choice(disclosure_purposes)

        add("HIPAA_MIN", "disclosure_event", doc_id, phi_id, purpose,
            start=disclose_s, end=end_s)

        # ~6% of disclosures exceed minimum necessary
        if random.random() < 0.06:
            add("HIPAA_MIN", "exceeds_minimum_necessary", doc_id, phi_id,
                start=disclose_s, end=end_s)

        # Track whether disclosure purpose is in exempt set
        if purpose in ("treatment", "legal", "compliance"):
            add("HIPAA_MIN", "exempt_disclosure", doc_id, phi_id, purpose,
                start=disclose_s, end=end_s)

    # ══════════════════════════════════════════════════════════════════
    # 10. HIPAA — Authorization-related events
    # ══════════════════════════════════════════════════════════════════

    # Unauthorized disclosure attempts (~3% of admissions)
    for rec in random.sample(admission_records, int(len(admission_records) * 0.03)):
        actor = rec["doctor"]
        phi_id = rec["phi"]
        event_date = rec["admit"] + timedelta(days=random.randint(0, 7))
        event_s = event_date.strftime("%Y-%m-%d")

        add("HIPAA_AUTH", "disclosure_without_authorization", actor, phi_id,
            start=event_s, end=sim_end)

    # Psychotherapy notes access events
    for phi_idx in psych_note_records:
        phi_id = f"phi_rec_{phi_idx}"
        # Some authorized accesses
        if random.random() < 0.7:
            accessor = f"doc_{random.randint(0, num_doctors - 1)}"
            purpose = random.choice(["originator_treatment", "training",
                                     "legal_defense"])
            event_date = rand_date(30, sim_days - 30)
            event_s = event_date.strftime("%Y-%m-%d")
            add("HIPAA_AUTH", "psychotherapy_access", accessor, phi_id, purpose,
                start=event_s, end=sim_end)
        # Some unauthorized accesses (~20%)
        if random.random() < 0.20:
            accessor = f"doc_{random.randint(0, num_doctors - 1)}"
            event_date = rand_date(30, sim_days - 30)
            event_s = event_date.strftime("%Y-%m-%d")
            add("HIPAA_AUTH", "psychotherapy_access_unauthorized", accessor, phi_id,
                start=event_s, end=sim_end)

    # Marketing use events (~1% of patients)
    marketing_patients = random.sample(range(num_patients), int(num_patients * 0.01))
    for pat_idx in marketing_patients:
        pat_id = f"pat_{pat_idx}"
        event_date = rand_date(30, sim_days - 30)
        event_s = event_date.strftime("%Y-%m-%d")
        comm_type = random.choice(["face_to_face", "nominal_gift", "email",
                                   "direct_mail", "phone"])
        add("HIPAA_AUTH", "marketing_communication", pat_id, comm_type,
            start=event_s, end=sim_end)

        # Check if authorized
        if comm_type not in ("face_to_face", "nominal_gift"):
            if random.random() < 0.3:
                add("HIPAA_AUTH", "marketing_authorized", pat_id,
                    start=event_s, end=sim_end)
            # else: unauthorized marketing — violation

    # Sale of PHI events (rare, ~0.2% of patients)
    sale_patients = random.sample(range(num_patients), max(1, int(num_patients * 0.002)))
    for pat_idx in sale_patients:
        pat_id = f"pat_{pat_idx}"
        event_date = rand_date(60, sim_days - 60)
        event_s = event_date.strftime("%Y-%m-%d")
        add("HIPAA_AUTH", "sale_of_phi", pat_id, start=event_s, end=sim_end)
        # ~40% have authorization for sale
        if random.random() < 0.4:
            add("HIPAA_AUTH", "sale_authorized", pat_id,
                start=event_s, end=sim_end)

    # ══════════════════════════════════════════════════════════════════
    # Build DataFrame & output
    # ══════════════════════════════════════════════════════════════════
    df = pd.DataFrame(facts)
    df = df[["kb_id", "category", "fact_name", "arg1", "arg2", "arg3",
             "start_date", "end_date"]]

    if out_path:
        df.to_csv(out_path, index=False)
        print(f"[KB Generator] Wrote {len(df)} facts to {out_path}")

    return df, admission_records


if __name__ == "__main__":
    import os
    script_dir = os.path.dirname(os.path.abspath(__file__))
    out_dir = os.path.join(script_dir, "data")
    os.makedirs(out_dir, exist_ok=True)
    df, _ = generate_kb(out_path=os.path.join(out_dir, "knowledge_base.csv"))
    print("\n=== Fact distribution by category ===")
    print(df["category"].value_counts())
    print("\n=== Fact distribution by name ===")
    print(df["fact_name"].value_counts())
