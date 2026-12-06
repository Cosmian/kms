import { getNoTTLVRequest } from "./utils";

export type QuantumSafety = "vulnerable" | "at-risk" | "safe" | "unknown";

interface CbomProperty {
    name: string;
    value: string;
}

export interface CbomComponent {
    "bom-ref": string;
    name: string;
    cryptoProperties?: {
        assetType?: string;
        relatedCryptoMaterialProperties?: { state?: string; size?: number; creationDate?: string };
        certificateProperties?: { subjectName?: string; notValidAfter?: string };
    };
    properties?: CbomProperty[];
}

/** One page of the CycloneDX document returned by `GET /v1/inventory/cbom`. */
export interface CbomDocument {
    metadata?: { properties?: CbomProperty[] };
    components: CbomComponent[];
}

export interface CbomFilters {
    owner?: string;
    /** Comma-separated tags. */
    tags?: string;
    state?: string;
}

const SAFETIES: readonly QuantumSafety[] = ["vulnerable", "at-risk", "safe", "unknown"];

const property = (properties: CbomProperty[] | undefined, name: string): string | undefined =>
    properties?.find((p) => p.name === name)?.value;

/** The keys and certificates of a document; the `algorithm` components are only references. */
export const cbomAssets = (document: CbomDocument): CbomComponent[] =>
    document.components.filter((c) => c.cryptoProperties?.assetType !== "algorithm");

export const assetProperty = (asset: CbomComponent, name: string): string | undefined => property(asset.properties, name);

export const assetSafety = (asset: CbomComponent): QuantumSafety => {
    const value = assetProperty(asset, "cosmian:quantum-safety");
    return SAFETIES.find((safety) => safety === value) ?? "unknown";
};

/** Number of assets per quantum-safety verdict. */
export const countBySafety = (document: CbomDocument): Record<QuantumSafety, number> => {
    const counts: Record<QuantumSafety, number> = { vulnerable: 0, "at-risk": 0, safe: 0, unknown: 0 };
    for (const asset of cbomAssets(document)) counts[assetSafety(asset)] += 1;
    return counts;
};

/** Append `page` to `merged`: algorithm components are shared between pages, so each `bom-ref` is kept once. */
export const mergeCbomPages = (merged: CbomDocument, page: CbomDocument): CbomDocument => {
    const seen = new Set(merged.components.map((c) => c["bom-ref"]));
    const components = [...merged.components, ...page.components.filter((c) => !seen.has(c["bom-ref"]))];
    const counts = countBySafety({ ...merged, components });
    const properties: CbomProperty[] = [
        { name: "cosmian:cbom-assets", value: String(cbomAssets({ ...merged, components }).length) },
        ...SAFETIES.map((safety) => ({ name: `cosmian:cbom-${safety}`, value: String(counts[safety]) })),
    ];
    const next = property(page.metadata?.properties, "cosmian:cbom-next-offset");
    if (next !== undefined) properties.push({ name: "cosmian:cbom-next-offset", value: next });
    return { ...merged, components, metadata: { ...merged.metadata, properties } };
};

const nextOffset = (page: CbomDocument): number | undefined => {
    const value = property(page.metadata?.properties, "cosmian:cbom-next-offset");
    return value === undefined ? undefined : Number(value);
};

/** Fetch the whole inventory, following the server pagination. */
export const fetchCbom = async (
    serverUrl: string,
    filters: CbomFilters,
    request: (path: string, serverUrl: string) => Promise<CbomDocument> = getNoTTLVRequest,
): Promise<CbomDocument> => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(filters)) {
        if (value) query.set(key, value);
    }
    const path = (offset: number) => {
        query.set("offset", String(offset));
        return `/v1/inventory/cbom?${query.toString()}`;
    };
    let merged = await request(path(0), serverUrl);
    let current = 0;
    for (let next = nextOffset(merged); next !== undefined && next > current;) {
        current = next;
        const page = await request(path(next), serverUrl);
        merged = mergeCbomPages(merged, page);
        next = nextOffset(page);
    }
    return merged;
};
