function Panel({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
