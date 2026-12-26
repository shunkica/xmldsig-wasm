import { ITEM_SIZE } from "./budget.ts";
import type { Budget } from "./budget.ts";
import type { ElementNode } from "./parse.ts";

/** From the document element down to an element. */
export type ElementPath = { localName: string; namespaceUri: string | null }[];

/** From the parent up. */
export function ancestorsOf(element: ElementNode): ElementNode[] {
    const ancestors: ElementNode[] = [];
    for (let ancestor = element.parent; ancestor; ancestor = ancestor.parent) {
        ancestors.push(ancestor);
    }
    return ancestors;
}

export const pathOf = (element: ElementNode): ElementPath =>
    [element, ...ancestorsOf(element)].reverse().map(({ localName, namespaceUri }) => ({ localName, namespaceUri }));

/** Count the memory that the path takes. */
export function keepPath(element: ElementNode, budget: Budget): void {
    budget.keep((1 + ancestorsOf(element).length) * ITEM_SIZE);
}
