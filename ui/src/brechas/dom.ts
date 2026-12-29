export const all = <T extends Element = HTMLElement>(q: string, from: ParentNode = document) => [...from.querySelectorAll<T>(q)]
export const one = <T extends Element = HTMLElement>(q: string, from: ParentNode = document) => from.querySelector<T>(q)!
