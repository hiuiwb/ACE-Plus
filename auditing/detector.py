"""
Violation Detector — Definition 6 (Equation 14-16).
Evaluates ODRL constraints via SPARQL ASK queries against the Oxigraph world state G_tau.
Returns evaluation results that feed into the ConflictResolver.
"""
from __future__ import annotations

from pyoxigraph import Store


class ViolationDetector:
    """SPARQL-based constraint evaluation for each policy rule."""

    # ── Prohibition checks ──────────────────────────────────────────────

    @staticmethod
    def check_gdpr_restriction(store: Store, actor_id: str, resource_id: str,
                               purpose: str) -> bool:
        """
        Rule 3 (Prohibition): Is the processing purpose explicitly restricted?
        Returns True if a restriction is found (prohibition fires → Vproh).
        """
        query = f"""
        PREFIX hospital: <http://example.com/ns/hospital#>
        ASK {{
            ?patient hospital:owns_phi_record hospital:{resource_id} .
            ?patient hospital:has_restriction hospital:{purpose} .
        }}
        """
        return bool(store.query(query))

    # ── Permission constraint checks ────────────────────────────────────

    @staticmethod
    def check_hipaa_auth(store: Store, actor_id: str, resource_id: str) -> bool:
        """
        Rule 1 (Permission constraint): Is the actor the assigned doctor of the patient
        who owns this resource?  Returns True if authorised (constraint satisfied).
        """
        query = f"""
        PREFIX hospital: <http://example.com/ns/hospital#>
        ASK {{
            ?patient hospital:owns_phi_record hospital:{resource_id} .
            hospital:{actor_id} hospital:is_doctor_of ?patient .
        }}
        """
        return bool(store.query(query))

    @staticmethod
    def check_hipaa_min_necessary(store: Store, actor_id: str, resource_id: str,
                                  accessed_attrs: dict | None = None) -> bool:
        """
        Rule 2 (Permission constraint): Does the actor's role permit access to the
        data attributes present in the resource?
        Returns True if the role covers all accessed attribute categories.
        """
        # If specific accessed attributes are provided, check each one
        if accessed_attrs:
            for attr_flag, attr_types in [
                ("clinical_note", ["diagnosis_code", "treatment_plan", "doctor_notes",
                                   "blood_pressure", "heart_rate"]),
                ("lab_result", ["blood_panel_results", "urinalysis", "biopsy_report"]),
                ("billing_info", ["insurance_provider", "home_address",
                                  "billing_amount", "credit_card_last4"]),
            ]:
                if accessed_attrs.get(attr_flag):
                    for attr in attr_types:
                        query = f"""
                        PREFIX hospital: <http://example.com/ns/hospital#>
                        ASK {{
                            hospital:{actor_id} hospital:has_role ?role .
                            ?role hospital:role_can_access_type hospital:{attr} .
                        }}
                        """
                        if not bool(store.query(query)):
                            return False
            return True

        # Fallback: generic check — role can access at least one attribute on the resource
        query = f"""
        PREFIX hospital: <http://example.com/ns/hospital#>
        ASK {{
            hospital:{actor_id} hospital:has_role ?role .
            hospital:{resource_id} hospital:has_attribute ?attribute .
            ?role hospital:role_can_access_type ?attribute .
        }}
        """
        return bool(store.query(query))

    # ── Prohibition checks (new actions) ──────────────────────────────

    @staticmethod
    def check_sale_no_authorization(store: Store, actor_id: str,
                                    resource_id: str) -> bool:
        """
        Rule 7 (Prohibition §164.508(a)(4)): Sale of PHI without authorization.
        Returns True if the patient owning the resource has NOT authorized
        the sale (prohibition fires → Vproh).
        """
        query = f"""
        PREFIX hospital: <http://example.com/ns/hospital#>
        ASK {{
            ?patient hospital:owns_phi_record hospital:{resource_id} .
            ?patient hospital:sale_authorized ?v .
        }}
        """
        return not bool(store.query(query))

    @staticmethod
    def check_psychotherapy_no_authorization(store: Store, actor_id: str,
                                             resource_id: str) -> bool:
        """
        Rule 5 (Prohibition §164.508(a)(2)): Disclosure of psychotherapy notes
        without specific authorization.
        Returns True if the actor has NO psychotherapy_access for this resource
        (prohibition fires → Vproh).
        """
        query = f"""
        PREFIX hospital: <http://example.com/ns/hospital#>
        ASK {{
            hospital:{actor_id} hospital:psychotherapy_access hospital:{resource_id} .
        }}
        """
        return not bool(store.query(query))

    @staticmethod
    def check_marketing_no_authorization(store: Store, actor_id: str,
                                         resource_id: str) -> bool:
        """
        Rule 6 (Prohibition §164.508(a)(3)): Marketing use of PHI without
        authorization.
        Returns True if the patient owning the resource has NOT authorized
        marketing (prohibition fires → Vproh).
        """
        query = f"""
        PREFIX hospital: <http://example.com/ns/hospital#>
        ASK {{
            ?patient hospital:owns_phi_record hospital:{resource_id} .
            ?patient hospital:marketing_authorized ?v .
        }}
        """
        return not bool(store.query(query))

    @staticmethod
    def check_no_valid_authorization(store: Store, actor_id: str,
                                     resource_id: str) -> bool:
        """
        Rule 4 (Prohibition): Disclosure without valid authorization.
        Returns True if the KB explicitly records this (actor, resource) pair
        as unauthorized (prohibition fires → Vproh).
        """
        query = f"""
        PREFIX hospital: <http://example.com/ns/hospital#>
        ASK {{
            hospital:{actor_id} hospital:disclosure_without_authorization hospital:{resource_id} .
        }}
        """
        return bool(store.query(query))

    @staticmethod
    def check_exceeds_minimum_necessary(store: Store, actor_id: str,
                                        resource_id: str) -> bool:
        """
        Prohibition: exceeds minimum necessary for disclosure.
        No KB facts available to evaluate — conservatively does not fire.
        """
        return False

    # ── Dispatcher ──────────────────────────────────────────────────────

    CHECKS = {
        "hipaa_auth": lambda det, s, a, r, attrs: det.check_hipaa_auth(s, a, r),
        "hipaa_min_necessary": lambda det, s, a, r, attrs: det.check_hipaa_min_necessary(s, a, r, attrs),
        "gdpr_restriction": lambda det, s, a, r, attrs: det.check_gdpr_restriction(
            s, a, r, attrs.get("purpose", "")),
        "sale_no_authorization": lambda det, s, a, r, attrs: det.check_sale_no_authorization(s, a, r),
        "psychotherapy_no_authorization": lambda det, s, a, r, attrs: det.check_psychotherapy_no_authorization(s, a, r),
        "marketing_no_authorization": lambda det, s, a, r, attrs: det.check_marketing_no_authorization(s, a, r),
        "no_valid_authorization": lambda det, s, a, r, attrs: det.check_no_valid_authorization(s, a, r),
        "exceeds_minimum_necessary": lambda det, s, a, r, attrs: det.check_exceeds_minimum_necessary(s, a, r),
    }

    @classmethod
    def evaluate_constraint(cls, constraint_id: str, store: Store,
                            actor: str, resource: str, attrs: dict) -> bool:
        """Dispatch to the appropriate SPARQL check by constraint_id."""
        fn = cls.CHECKS.get(constraint_id)
        if fn is None:
            return True  # no constraint to check (e.g., duty triggers)
        return fn(cls, store, actor, resource, attrs)
