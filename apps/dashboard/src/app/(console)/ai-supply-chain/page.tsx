import { ComponentInventory } from "@/components/component-inventory";
import { SupplyChainPage } from "@/components/supply-chain-page";

export default async function SupplyChain({
  searchParams,
}: {
  searchParams: Promise<{ view?: string }>;
}) {
  const records = (await searchParams).view === "records";
  return records ? <ComponentInventory view="supply-chain" /> : <SupplyChainPage />;
}
