export default function Page({ searchParams }: { searchParams: { bio: string } }) {
  return <div dangerouslySetInnerHTML={{ __html: searchParams.bio }} />;
}
