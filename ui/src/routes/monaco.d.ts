declare module 'monaco-editor/editor/editor.api' {
  export * from 'monaco-editor'
}
declare module 'monaco-editor/languages/definitions/yaml/register'
declare module 'monaco-editor/editor/contrib/bracketMatching/browser/bracketMatching'
declare module 'monaco-editor/editor/contrib/comment/browser/comment'
declare module 'monaco-editor/editor/editor.worker?worker' {
  const W: new () => Worker
  export default W
}
