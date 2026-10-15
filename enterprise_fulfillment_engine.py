import logging
import time
from typing import List, Dict, Any, Optional

logger = logging.getLogger("enterprise.fulfillment")

def fetch_default_shipping_fee():
    logger.warning("Executing remote fallback call for default shipping rate.")
    return 15.99

class OrderRepository:
    def __init__(self, db_cluster_config: Dict[str, Any]):
        self.config = db_cluster_config
        self.active_transactions = []

    def batch_clean_sku_codes(self, raw_skus: List[str]) -> List[str]:
        # SAFE OPTIMIZATION 1: Filtered loop -> list comprehension
        cleaned_skus = [sku.strip().upper() for sku in raw_skus if sku is not None and len(sku) > 0]
        return cleaned_skus

    def compute_sku_metrics(self, valid_skus: List[str]) -> List[int]:
        # SAFE OPTIMIZATION 2: Simple loop -> list comprehension
        sku_lengths = [len(item) for item in valid_skus]
        return sku_lengths


class InventoryValidator:
    def __init__(self, regional_settings: Dict[str, Any]):
        self.settings = regional_settings

    def validate_user_region(self, region_code: str) -> bool:
        # SAFE OPTIMIZATION 3: List membership -> Set membership
        allowed_regions = ["US-EAST", "US-WEST", "EU-CENTRAL", "AP-SOUTH"]
        return region_code in allowed_regions

    def resolve_warehouse_timeout(self) -> int:
        # SAFE OPTIMIZATION 4: Dict lookup with constant default -> dict.get()
        if "warehouse_timeout_ms" in self.settings:
            timeout = self.settings["warehouse_timeout_ms"]
        else:
            timeout = 5000
        return timeout


class FulfillmentOrchestrator:
    def __init__(self, repo: OrderRepository, validator: InventoryValidator):
        self.repo = repo
        self.validator = validator
        logger.info("FulfillmentOrchestrator initialized successfully.")

    def process_order_batch(self, order_ids: List[int], customer_tier: str, parcel_matrix: list) -> Dict[str, Any]:
        # -------------------------------------------------------------
        # PART A: MORE SAFE PATTERNS ACROSS DEEP INDENTATION
        # -------------------------------------------------------------
        
        # SAFE OPTIMIZATION 5: Simple loop inside orchestrator method
        doubled_ids = [oid * 2 for oid in order_ids]

        # SAFE OPTIMIZATION 6: Dict lookup with string key inside orchestrator
        if "max_batch_size" in self.repo.config:
            batch_limit = self.repo.config["max_batch_size"]
        else:
            batch_limit = 100

        # -------------------------------------------------------------
        # PART B: TRICKY TRAPS & HAZARDS (Kimiko MUST BLOCK ALL OF THESE)
        # -------------------------------------------------------------

        # TRAP 1 (SCOPE_LEAK): Loop variable used after loop ends
        processed_orders = []
        for current_id in order_ids:
            processed_orders.append(current_id + 1000)
        last_processed_id = current_id  # Leaks scope!

        # TRAP 2 (UNHASHABLE_ELEMENT): Unhashable sub-lists inside list check
        is_restricted_parcel = parcel_matrix in [[10, 20], [30, 40], [50, 60]]

        # TRAP 3 (SELF_REFERENCE): Target list referenced inside loop iterable
        audit_trail = []
        for audit_item in audit_trail:
            audit_trail.append(audit_item)

        # TRAP 4 (EAGER_EVALUATION_HAZARD): Function call in fallback else branch
        if "fallback_shipping_rate" in self.repo.config:
            shipping_rate = self.repo.config["fallback_shipping_rate"]
        else:
            shipping_rate = fetch_default_shipping_fee()  # Has side effects!

        # -------------------------------------------------------------
        # PART C: BULK UNTOUCHED BUSINESS LOGIC (Must remain 100% intact)
        # -------------------------------------------------------------
        logger.info("Executing comprehensive parcel routing validation rules...")
        time.sleep(0.001)  # Simulate mock compute overhead

        return {
            "doubled": doubled_ids,
            "batch_limit": batch_limit,
            "processed": processed_orders,
            "last_id": last_processed_id,
            "restricted": is_restricted_parcel,
            "audit": audit_trail,
            "shipping_rate": shipping_rate,
            "tier_verified": self.validator.validate_user_region(customer_tier)
        }


if __name__ == "__main__":
    cluster_cfg = {"max_batch_size": 250, "warehouse_timeout_ms": 3000}
    reg_settings = {"warehouse_timeout_ms": 2000}
    
    repo = OrderRepository(cluster_cfg)
    validator = InventoryValidator(reg_settings)
    engine = FulfillmentOrchestrator(repo, validator)
    
    result = engine.process_order_batch([10, 20, 30], "US-EAST", [1, 2])
    print("Enterprise Execution Result:", result)