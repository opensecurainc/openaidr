export function groupPostureApps<Asset extends {id:string; name:string; product:string|null}>(items:readonly Asset[]):Asset[][] {
  const groups = new Map<string,Asset[]>();
  for (const item of items) {
    // Approval aliases can share a product ID across differently named apps.
    const key = JSON.stringify(item.product ? [item.product,item.name.toLowerCase()] : [null,item.id]);
    const copies = groups.get(key);
    if (copies) copies.push(item);
    else groups.set(key,[item]);
  }
  return [...groups.values()];
}
